//! The simulation engine: one handler per descriptor method, choosing between match rules, sequences, canned
//! responses, HTTP transcoding, replay, a gRPC backend and generated data; with latency, error rate and chaos.
use super::config::*;
use super::crud::{self, Crud};
use super::fake::*;
use super::http_backend::*;
use super::record::*;
use super::*;
use prost_reflect::{DescriptorPool, DynamicMessage, MessageDescriptor, SerializeOptions};
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use std::sync::Mutex;

#[derive(Clone, Default)]
pub struct SimOpts {
    pub descs: Vec<Vec<u8>>,
    pub desc_paths: Vec<String>,
    pub config_path: Option<String>,
    pub config_inline: Option<Value>,
    pub mocks: Map<String, Value>,
    pub maps: Vec<String>,
    pub http_backend: Option<String>,
    pub http_ca: Option<String>,
    pub grpc_backend: Option<String>,
    pub backend_ca: Option<String>,
    pub forward_headers: Vec<String>,
    pub seed: Option<u64>,
    pub chaos: Option<f64>,
    pub latency_ms: Option<u64>,
    pub jitter_ms: Option<u64>,
    pub error_rate: Option<f64>,
    pub generate: Option<bool>,
    pub stream_count: Option<u32>,
    pub stream_interval_ms: Option<u64>,
    pub record: Option<String>,
    pub replay: Option<String>,
    /// poll the config file and hot-reload on change (default on when a file is given)
    pub no_watch: bool,
    /// ignore http mappings and backends in the config (serve generated / mock data only)
    pub simulate: bool,
    pub admin: Option<String>,
    pub admin_tls: bool,
    pub policy: Option<Policy>,
    /// bind GetX/ListX/CreateX/UpdateX/DeleteX to in-memory tables
    pub crud: bool,
    pub state_file: Option<String>,
}

/// File (or inline JSON) + command-line overlay -> the configuration in effect.
pub fn effective(o: &SimOpts) -> Result<(FileCfg, Value)> {
    let mut raw: Value = match (&o.config_path, &o.config_inline) {
        (Some(p), _) => serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| anyhow!("{p}: {e}"))?).map_err(|e| anyhow!("{p}: {e}"))?,
        (None, Some(v)) => v.clone(),
        _ => json!({}),
    };
    if !raw.is_object() { bail!("config must be a JSON object"); }
    let top = raw.as_object_mut().unwrap();
    for k in ["methods", "defaults"] { if !top.get(k).map(|v| v.is_object()).unwrap_or(false) { top.insert(k.into(), json!({})); } }
    for (k, v) in &o.mocks { top["methods"].as_object_mut().unwrap().entry(norm_method(k)).or_insert_with(|| json!({}))["response"] = v.clone(); }
    for spec in &o.maps {
        let (m, rest) = spec.split_once('=').ok_or_else(|| anyhow!("--map {spec:?}: use 'pkg.Svc/Method=GET /path/{{id}}'"))?;
        let (verb, url) = match rest.trim().split_once(' ') { Some((v, u)) if v.chars().all(|c| c.is_ascii_alphabetic()) => (v.to_ascii_uppercase(), u.trim().to_string()), _ => ("POST".to_string(), rest.trim().to_string()) };
        top["methods"].as_object_mut().unwrap().entry(norm_method(m)).or_insert_with(|| json!({}))["http"] = json!({"method": verb, "url": url});
    }
    if o.crud { top.insert("crud".into(), json!(true)); }
    if let Some(f) = &o.state_file { top.insert("stateFile".into(), json!(f)); }
    let d = top["defaults"].as_object_mut().unwrap();
    if let Some(v) = o.latency_ms { d.insert("latencyMs".into(), json!(v)); }
    if let Some(v) = o.jitter_ms { d.insert("jitterMs".into(), json!(v)); }
    if let Some(v) = o.error_rate { d.insert("errorRate".into(), json!(v)); }
    if let Some(v) = o.generate { d.insert("generate".into(), json!(v)); }
    if let Some(v) = o.stream_count { d.insert("streamCount".into(), json!(v)); }
    if let Some(v) = o.stream_interval_ms { d.insert("streamIntervalMs".into(), json!(v)); }
    if !o.forward_headers.is_empty() {
        let mut hs: Vec<Value> = top.get("forwardHeaders").and_then(|v| v.as_array().cloned()).unwrap_or_default();
        for h in &o.forward_headers { hs.push(json!(h)); }
        top.insert("forwardHeaders".into(), Value::Array(hs));
    }
    let mut raw = raw;
    if o.simulate {
        // --simulate: ignore every http mapping and backend so a pulled OpenAPI config serves generated/mock data
        if let Some(top) = raw.as_object_mut() {
            top.remove("backend");
            if let Some(ms) = top.get_mut("methods").and_then(|m| m.as_object_mut()) { for (_, m) in ms.iter_mut() { if let Some(mo) = m.as_object_mut() { mo.remove("http"); } } }
        }
    }
    let cfg: FileCfg = serde_json::from_value(raw.clone()).map_err(|e| anyhow!("config: {e}"))?;
    Ok((cfg, raw))
}

pub struct MInfo { pub path: String, pub kind: Kind, pub input: MessageDescriptor, pub output: MessageDescriptor, pub annot: Option<HttpPlan>, pub default_http: HttpPlan }
impl MInfo { pub fn server_streaming(&self) -> bool { matches!(self.kind, Kind::ServerStream | Kind::Bidi) } }

#[derive(Default)]
pub struct MState { pub calls: AtomicU64, pub errors: AtomicU64, pub seq: AtomicU64, pub cursors: Mutex<HashMap<String, usize>> }

pub struct Engine {
    pub pool: DescriptorPool,
    pub desc_bytes: Vec<Bytes>,
    pub opts: SimOpts,
    pub policy: Policy,
    pub listen: Option<String>,
    snap: RwLock<Arc<Snapshot>>,
    pub methods: Vec<Arc<MInfo>>,
    pub state: HashMap<String, Arc<MState>>,
    calls: Mutex<VecDeque<Value>>,
    conns: Mutex<BTreeMap<String, (String, u64)>>,
    next_id: AtomicU64,
    rng: Mutex<Rng>,
    seed: u64,
    seeded: bool,
    base_ts: i64,
    chaos: f64,
    http: Arc<HttpClient>,
    backend: Option<Arc<Backend>>,
    recorder: Option<Recorder>,
    replay: Option<Replay>,
    pub started_ms: u64,
    last_reload: Mutex<Value>,
    crud: Mutex<Crud>,
}

fn rel_path(cfg: Option<&str>, p: &str) -> String {
    if std::path::Path::new(p).exists() { return p.to_string(); }
    if let Some(c) = cfg { if let Some(d) = std::path::Path::new(c).parent() { let j = d.join(p); if j.exists() { return j.display().to_string(); } } }
    p.to_string()
}

impl Engine {
    pub fn new(opts: SimOpts) -> Result<Arc<Engine>> {
        let (cfg, raw) = effective(&opts)?;
        let mut desc_bytes: Vec<Bytes> = opts.descs.iter().map(|d| Bytes::from(d.clone())).collect();
        let mut desc_paths = opts.desc_paths.clone();
        for p in cfg.desc.iter().chain(cfg.descs.iter()) {
            let rp = rel_path(opts.config_path.as_deref(), p);
            desc_bytes.push(Bytes::from(std::fs::read(&rp).map_err(|e| anyhow!("desc {rp}: {e}"))?));
            desc_paths.push(rp);
        }
        if desc_bytes.is_empty() { bail!("no descriptor set: pass --desc FILE or \"desc\" in the config"); }
        let mut pool = DescriptorPool::new();
        for d in &desc_bytes { pool.decode_file_descriptor_set(d.clone()).map_err(|e| anyhow!("bad descriptor set: {e}"))?; }
        let backend_cfg = cfg.backend.clone().unwrap_or_default();
        let http_base = opts.http_backend.clone().or(backend_cfg.http.clone());
        let policy = opts.policy.or_else(|| cfg.policy.as_deref().and_then(Policy::parse)).unwrap_or(Policy::Hybrid);
        let snap = compile(&cfg, &pool, http_base.is_some(), raw)?;
        let mut methods = vec![]; let mut state = HashMap::new();
        for svc in pool.services() {
            let n = svc.full_name();
            if n.starts_with("grpc.health.") || n.starts_with("grpc.reflection.") { continue; }
            for m in svc.methods() {
                let path = format!("{}/{}", n, m.name());
                let kind = match (m.is_client_streaming(), m.is_server_streaming()) { (false, false) => Kind::Unary, (false, true) => Kind::ServerStream, (true, false) => Kind::ClientStream, (true, true) => Kind::Bidi };
                state.insert(path.clone(), Arc::new(MState::default()));
                methods.push(Arc::new(MInfo { path, kind, input: m.input(), output: m.output(), annot: annotation_plan(&m), default_http: default_plan(&m) }));
            }
        }
        let seeded = opts.seed.or(cfg.seed).is_some();
        let seed = opts.seed.or(cfg.seed).unwrap_or_else(|| now_ms() ^ 0x5DEECE66D);
        let chaos = opts.chaos.or(match &cfg.chaos { Some(Value::Bool(true)) => Some(0.2), Some(Value::Number(n)) => n.as_f64(), _ => None }).unwrap_or(0.0).clamp(0.0, 1.0);
        let grpc = opts.grpc_backend.clone().or(backend_cfg.grpc.clone());
        let backend = match &grpc { Some(t) => Some(Backend::new(t, policy, opts.backend_ca.as_deref().or(backend_cfg.ca.as_deref()))?), None => None };
        let http = Arc::new(HttpClient::new(http_base, policy, opts.http_ca.clone().or(backend_cfg.ca.clone())));
        let record = opts.record.clone().or(cfg.record.clone());
        let recorder = match &record { Some(d) => Some(Recorder::new(d, &desc_paths)?), None => None };
        let replay = match opts.replay.clone().or(cfg.replay.clone()) { Some(d) => Some(Replay::load(&d)?), None => None };
        let listen = cfg.listen.clone();
        let state_file = opts.state_file.clone().or(cfg.state_file.clone());
        let mut crud_state = Crud { state_file: state_file.clone(), ..Default::default() };
        if let Some(f) = &state_file { if let Ok(t) = std::fs::read_to_string(f) { crud_state.loaded = serde_json::from_str(&t).map_err(|e| anyhow!("--state-file {f}: {e}"))?; } }
        crud_state.sync(&snap.tables, &pool, seed)?;
        Ok(Arc::new(Engine {
            pool, desc_bytes, policy, listen, snap: RwLock::new(Arc::new(snap)), methods, state, calls: Mutex::new(VecDeque::new()), conns: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1), rng: Mutex::new(Rng::new(seed ^ 0xA5A5)), seed, seeded, base_ts: if seeded { 1_767_225_600 } else { (now_ms() / 1000) as i64 }, chaos,
            http, backend, recorder, replay, started_ms: now_ms(), last_reload: Mutex::new(Value::Null), crud: Mutex::new(crud_state), opts,
        }))
    }

    pub fn snap(&self) -> Arc<Snapshot> { self.snap.read().unwrap().clone() }
    pub fn services_all(&self) -> Vec<String> { let s: BTreeSet<String> = self.methods.iter().filter_map(|m| m.path.split('/').next().map(str::to_string)).collect(); s.into_iter().collect() }
    pub fn service_count(&self) -> usize { let s: BTreeSet<&str> = self.methods.iter().filter_map(|m| m.path.split('/').next()).collect(); s.len() }

    /// Re-reads the config; on error the running configuration stays.
    pub fn reload(&self) -> Result<()> {
        let (cfg, raw) = effective(&self.opts)?;
        let snap = compile(&cfg, &self.pool, self.http.base.is_some(), raw)?;
        { let mut c = self.crud.lock().unwrap(); c.sync(&snap.tables, &self.pool, self.seed)?; c.save(); }
        *self.snap.write().unwrap() = Arc::new(snap);
        *self.last_reload.lock().unwrap() = json!(now_ms());
        Ok(())
    }

    pub fn reset(&self) {
        { let snap = self.snap(); let mut c = self.crud.lock().unwrap(); c.tables.clear(); c.loaded = Value::Null; let _ = c.sync(&snap.tables, &self.pool, self.seed); c.save(); }
        self.calls.lock().unwrap().clear(); self.conns.lock().unwrap().clear();
        for s in self.state.values() { s.calls.store(0, Ordering::Relaxed); s.errors.store(0, Ordering::Relaxed); s.seq.store(0, Ordering::Relaxed); s.cursors.lock().unwrap().clear(); }
    }

    pub fn mode_of(&self, mi: &MInfo) -> &'static str {
        let snap = self.snap();
        if let Some(p) = snap.methods.get(&mi.path) {
            if p.http.is_some() { return "http"; }
            if !p.rules.is_empty() || !p.sequence.is_empty() || p.error.is_some() || p.response.is_some() { return "mock"; }
        }
        if snap.binds.contains_key(&mi.path) { return "crud"; }
        if self.replay.as_ref().map(|r| r.has(&mi.path)).unwrap_or(false) { return "replay"; }
        if self.backend.is_some() { return "grpc-backend"; }
        if self.http.base.is_some() { return "http"; }
        if snap.defaults.generate { "generated" } else { "unimplemented" }
    }
    pub fn summary(&self) -> Vec<String> {
        let mut v = vec![format!("serving {} services, {} methods: {}", self.service_count(), self.methods.len(), self.modes().iter().map(|(m, k)| format!("{m}={k}")).collect::<Vec<_>>().join(", "))];
        if self.replay.is_some() { v.push(format!("replay: {} recorded calls from {}", self.replay.as_ref().map(|r| r.total()).unwrap_or(0), self.replay.as_ref().map(|r| r.dir.clone()).unwrap_or_default())); }
        if let Some(r) = &self.recorder { v.push(format!("recording forwarded calls to {} (edit {}/{CONFIG_NAME})", r.dir(), r.dir())); }
        if self.chaos > 0.0 { v.push(format!("chaos on: {:.0}% of calls fail or drop", self.chaos * 100.0)); }
        v
    }
    pub fn modes(&self) -> Vec<(String, &'static str)> { self.methods.iter().map(|m| (m.path.clone(), self.mode_of(m))).collect() }

    // ---- registration -----------------------------------------------------------------------------------------
    pub fn install(self: &Arc<Self>, mut b: GrpcServerBuilder) -> GrpcServerBuilder {
        for mi in &self.methods {
            let (eng, mi2) = (self.clone(), mi.clone());
            let f: HandlerFn = Arc::new(move |ctx, inb| { let (eng, mi) = (eng.clone(), mi2.clone()); async move { eng.call(mi, ctx, inb).await }.boxed() });
            b = b.add(&mi.path, mi.kind, f);
        }
        for d in &self.desc_bytes { b.descriptors.push(d.clone()); }
        b.health = true; b.reflection = true;
        if let Some(be) = &self.backend { if b.fallback.is_none() { b = b.backend(be); } }
        b
    }

    fn roll(&self) -> f64 { self.rng.lock().unwrap().f64() }

    fn req_json(&self, mi: &MInfo, b: &Bytes) -> Result<(Value, Value), Status> {
        let m = DynamicMessage::decode(mi.input.clone(), b.clone()).map_err(|e| Status::new(code::INVALID_ARGUMENT, format!("request does not match {}: {e}", mi.input.full_name())))?;
        let ser = |skip: bool| m.serialize_with_options(serde_json::value::Serializer, &SerializeOptions::new().skip_default_fields(skip).use_proto_field_name(true).stringify_64_bit_integers(false)).map_err(|e| Status::new(code::INTERNAL, e.to_string()));
        Ok((ser(false)?, ser(true)?))
    }
    fn out_json(mi: &MInfo, b: &Bytes) -> Option<Value> {
        let m = DynamicMessage::decode(mi.output.clone(), b.clone()).ok()?;
        m.serialize_with_options(serde_json::value::Serializer, &SerializeOptions::new().use_proto_field_name(true).stringify_64_bit_integers(false).skip_default_fields(true)).ok()
    }

    async fn call(self: Arc<Self>, mi: Arc<MInfo>, ctx: Ctx, inb: MsgStream) -> Result<MsgStream, Status> {
        self.state[&mi.path].calls.fetch_add(1, Ordering::Relaxed);
        let peer = ctx.peer.map(|p| p.to_string()).unwrap_or_default();
        { let mut c = self.conns.lock().unwrap(); if c.len() < 1000 || c.contains_key(&peer) { let e = c.entry(peer.clone()).or_insert((ctx.key_exchange.clone(), 0)); e.1 += 1; } }
        let info = Arc::new(Mutex::new(Info { mode: "generated", via: None, upstream: None, req: Value::Null, compact: Value::Null, req_set: false }));
        let mut pend = Pending { eng: self.clone(), mi: mi.clone(), peer, kx: ctx.key_exchange.clone(), deadline: ctx.deadline, start: Instant::now(), info: info.clone(), resp: vec![], nresp: 0, done: false, id: self.next_id.fetch_add(1, Ordering::Relaxed) };
        match self.call_inner(&mi, &ctx, inb, &info).await {
            Ok(s) => Ok(Tee { inner: s, pend: Some(pend) }.boxed()),
            Err(e) => { pend.finish(&e); Err(e) }
        }
    }

    async fn call_inner(self: &Arc<Self>, mi: &Arc<MInfo>, ctx: &Ctx, mut inb: MsgStream, info: &Arc<Mutex<Info>>) -> Result<MsgStream, Status> {
        if matches!(mi.kind, Kind::ClientStream | Kind::Bidi) && self.explicit(mi).is_none() && self.replay.is_none() {
            if let Some(be) = &self.backend { info.lock().unwrap().mode = "grpc-backend"; return be.call(ctx.clone(), inb).await; }
        }
        match mi.kind {
            Kind::Unary => { let b = one_msg(&mut inb).await?; self.produce(mi, ctx, b, info).await }
            Kind::ServerStream => { let b = match inb.next().await { Some(r) => r?, None => return Err(Status::new(code::INTERNAL, "request carried no message")) }; self.produce(mi, ctx, b, info).await }
            Kind::ClientStream => {
                let mut first = None;
                while let Some(m) = inb.next().await { let m = m?; if first.is_none() { first = Some(m); } }
                self.produce(mi, ctx, first.unwrap_or_default(), info).await
            }
            Kind::Bidi => {
                let (eng, mi, ctx, info) = (self.clone(), mi.clone(), ctx.clone(), info.clone());
                Ok(inb.then(move |m| { let (eng, mi, ctx, info) = (eng.clone(), mi.clone(), ctx.clone(), info.clone()); async move {
                    match m { Ok(b) => eng.produce(&mi, &ctx, b, &info).await.unwrap_or_else(|e| stream::once(async move { Err(e) }).boxed()), Err(e) => stream::once(async move { Err(e) }).boxed() }
                } }).flatten().boxed())
            }
        }
    }

    fn explicit(&self, mi: &MInfo) -> Option<()> {
        let s = self.snap();
        let p = s.methods.get(&mi.path)?;
        (p.http.is_some() || !p.rules.is_empty() || !p.sequence.is_empty() || p.error.is_some() || p.response.is_some()).then_some(())
    }

    fn msgs(&self, mi: &MInfo, o: &Outcome, interval: Duration) -> Result<MsgStream, Status> {
        match o {
            Outcome::Err(s) => Err(s.clone()),
            Outcome::Resp(v) => {
                let items: Result<Vec<Bytes>, Status> = v.iter().map(|x| encode_tolerant(&mi.output, x).map_err(|e| Status::new(code::INTERNAL, e))).collect();
                Ok(msgs_stream(items?, interval))
            }
        }
    }

    async fn produce(self: &Arc<Self>, mi: &Arc<MInfo>, ctx: &Ctx, reqb: Bytes, info: &Arc<Mutex<Info>>) -> Result<MsgStream, Status> {
        let snap = self.snap();
        let mp = snap.methods.get(&mi.path);
        let d = &snap.defaults;
        let st = self.state[&mi.path].clone();
        let (full, compact) = self.req_json(mi, &reqb)?;
        { let mut i = info.lock().unwrap(); if !i.req_set { i.req = full.clone(); i.compact = compact.clone(); i.req_set = true; } }
        let set = |mode: &'static str| info.lock().unwrap().mode = mode;
        let interval = Duration::from_millis(mp.and_then(|p| p.stream_interval_ms).unwrap_or(d.stream_interval_ms));
        // latency + jitter
        let (lat, jit) = (mp.and_then(|p| p.latency_ms).unwrap_or(d.latency_ms), mp.and_then(|p| p.jitter_ms).unwrap_or(d.jitter_ms));
        if lat + jit > 0 {
            let extra = if jit > 0 { self.rng.lock().unwrap().below(jit + 1) } else { 0 };
            tokio::select! { _ = tokio::time::sleep(Duration::from_millis(lat + extra)) => {}, _ = ctx.cancelled() => return Err(Status::new(code::CANCELLED, "cancelled")) }
        }
        // random failures
        let rate = mp.and_then(|p| p.error_rate).unwrap_or(d.error_rate);
        if rate > 0.0 && self.roll() < rate { set("mock"); return Err(Status::new(code::UNAVAILABLE, "simulated error (errorRate)")); }
        let mut drop_after_first = false;
        if self.chaos > 0.0 && self.roll() < self.chaos {
            match self.roll() {
                r if r < 0.4 => return Err(Status::new(code::UNAVAILABLE, "chaos: service unavailable")),
                r if r < 0.7 => return Err(Status::new(code::DEADLINE_EXCEEDED, "chaos: deadline exceeded")),
                _ => { if !mi.server_streaming() { return Err(Status::new(RESET_CODE, "chaos: stream reset")); } drop_after_first = true; }
            }
        }
        let out = self.pick(mi, ctx, mp, d, &st, &full, &compact, &reqb, info, &snap, interval).await?;
        Ok(if drop_after_first { out.take(1).chain(stream::once(async { Err(Status::new(RESET_CODE, "chaos: stream reset mid-stream")) })).boxed() } else { out })
    }

    #[allow(clippy::too_many_arguments)]
    async fn pick(self: &Arc<Self>, mi: &Arc<MInfo>, ctx: &Ctx, mp: Option<&MethodPlan>, d: &Resolved, st: &Arc<MState>, full: &Value, compact: &Value, reqb: &Bytes, info: &Arc<Mutex<Info>>, snap: &Arc<Snapshot>, interval: Duration) -> Result<MsgStream, Status> {
        let set = |mode: &'static str| info.lock().unwrap().mode = mode;
        if let Some(p) = mp {
            for r in &p.rules { if r.when.iter().all(|(path, c)| cond_ok(full, path, c)) { set("mock"); return self.msgs(mi, &r.out, interval); } }
            if !p.sequence.is_empty() { let i = st.seq.fetch_add(1, Ordering::Relaxed) as usize % p.sequence.len(); set("mock"); return self.msgs(mi, &p.sequence[i], interval); }
            if let Some(e) = &p.error { set("mock"); return Err(e.clone()); }
            if let Some(plan) = &p.http { set("http"); return self.http_call(mi, ctx, plan, full, compact, info, snap).await; }
            if let Some(r) = &p.response { set("mock"); return self.msgs(mi, &Outcome::Resp(r.clone()), interval); }
        }
        if let Some(b) = snap.binds.get(&mi.path) {
            set("crud");
            let (items, changed) = { let mut c = self.crud.lock().unwrap(); let r = crud::exec(&mut c, self.seed, mi, b, full, compact)?; if r.1 { c.save(); } r };
            let _ = changed;
            return Ok(msgs_stream(items, interval));
        }
        if let Some(rp) = &self.replay {
            if let Some(e) = rp.lookup(&mi.path, full, &st.cursors) {
                set("replay");
                return match &e.err { Some(s) => Err(s.clone()), None => self.msgs(mi, &Outcome::Resp(e.resp.clone()), interval) };
            }
        }
        if let Some(be) = &self.backend {
            { let mut i = info.lock().unwrap(); i.mode = "grpc-backend"; i.via = Some("grpc-backend"); }
            return be.call(ctx.clone(), stream::once(futures_util::future::ready(Ok(reqb.clone()))).boxed()).await;
        }
        if self.http.base.is_some() {
            set("http");
            let plan = mi.annot.clone().unwrap_or_else(|| mi.default_http.clone());
            return self.http_call(mi, ctx, &plan, full, compact, info, snap).await;
        }
        if d.generate {
            set("generated");
            let n = if mi.server_streaming() { mp.and_then(|p| p.stream_count).unwrap_or(d.stream_count) as usize } else { 1 };
            let call_no = if self.seeded { 0 } else { st.calls.load(Ordering::Relaxed) };
            let mut items = vec![];
            for i in 0..n {
                let mut g = Gen { rng: Rng::keyed(self.seed, &[mi.path.as_bytes(), full.to_string().as_bytes(), &(i as u64).to_le_bytes(), &call_no.to_le_bytes()]), base_ts: self.base_ts };
                let v = g.message(&mi.output, 0);
                items.push(encode_tolerant(&mi.output, &v).map_err(|e| Status::new(code::INTERNAL, format!("generated message: {e}")))?);
            }
            return Ok(msgs_stream(items, interval));
        }
        Err(Status::new(code::UNIMPLEMENTED, format!("no response configured for {} (generate is off)", mi.path)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn http_call(&self, mi: &Arc<MInfo>, ctx: &Ctx, plan: &HttpPlan, full: &Value, compact: &Value, info: &Arc<Mutex<Info>>, snap: &Arc<Snapshot>) -> Result<MsgStream, Status> {
        let prep = prepare(plan, self.http.base.as_deref(), full, compact, &ctx.metadata, &snap.forward_headers, mi.server_streaming())?;
        let mut reply = self.http.send(prep, ctx.deadline).await?;
        { let mut i = info.lock().unwrap(); i.via = Some("http"); i.upstream = Some(reply.up.clone()); }
        if !(200..300).contains(&reply.status) {
            let body = read_body(&mut reply, 1 << 20).await.unwrap_or_default();
            return Err(error_status(&reply, &body, plan));
        }
        if mi.server_streaming() { return Ok(into_stream(reply, mi.output.clone(), plan.response_map.clone())); }
        let body = read_body(&mut reply, 16 << 20).await?;
        let m = unary_body(&mi.output, &body, plan)?;
        Ok(stream::once(async move { Ok(m) }).boxed())
    }

    // ---- admin views -------------------------------------------------------------------------------------------
    pub fn methods_json(&self) -> Value {
        Value::Array(self.methods.iter().map(|m| { let s = &self.state[&m.path]; json!({"method": m.path, "kind": format!("{:?}", m.kind), "mode": self.mode_of(m), "input": m.input.full_name(), "output": m.output.full_name(), "calls": s.calls.load(Ordering::Relaxed), "errors": s.errors.load(Ordering::Relaxed)}) }).collect())
    }
    pub fn calls_json(&self, limit: usize) -> Value {
        let c = self.calls.lock().unwrap();
        Value::Array(c.iter().rev().take(limit).cloned().collect())
    }
    pub fn tables_json(&self) -> Value { self.crud.lock().unwrap().to_json() }
    /// POST /verify: how many recorded calls match {"method", "match", "status"?}, checked against "times".
    pub fn verify(&self, v: &Value) -> Result<Value, String> {
        let method = norm_method(v["method"].as_str().ok_or("verify needs \"method\"")?);
        if !self.state.contains_key(&method) { return Err(format!("unknown method {method}")); }
        let mut conds = vec![];
        if let Some(m) = v.get("match").and_then(|m| m.as_object()) { for (k, c) in m { conds.push((k.clone(), parse_cond(c).map_err(|e| format!("match {k}: {e}"))?)); } }
        let status = match v.get("status") { Some(Value::Null) | None => None, Some(s) => Some(parse_code(s).map_err(|e| e.to_string())?) };
        let matching: Vec<Value> = self.calls.lock().unwrap().iter().filter(|c| c["method"] == method.as_str() && conds.iter().all(|(p, cd)| cond_ok(&c["request"], p, cd)) && status.map(|s| c["status"]["code"].as_i64() == Some(s as i64)).unwrap_or(true)).cloned().collect();
        let count = matching.len() as u64;
        let t = &v["times"];
        let (mut lo, mut hi): (u64, Option<u64>) = (1, None);
        match t {
            Value::Number(n) => { lo = n.as_u64().unwrap_or(1); hi = Some(lo); }
            Value::Object(o) => {
                lo = o.get("atLeast").and_then(|x| x.as_u64()).unwrap_or(if o.contains_key("atMost") || o.contains_key("exactly") { 0 } else { 1 });
                hi = o.get("atMost").and_then(|x| x.as_u64());
                if let Some(e) = o.get("exactly").and_then(|x| x.as_u64()) { lo = e; hi = Some(e); }
            }
            _ => {}
        }
        let pass = count >= lo && hi.map(|h| count <= h).unwrap_or(true);
        Ok(json!({"pass": pass, "count": count, "expected": {"atLeast": lo, "atMost": hi}, "method": method, "matching": matching.into_iter().rev().take(50).collect::<Vec<_>>()}))
    }
    pub fn connections_json(&self) -> Value {
        Value::Array(self.conns.lock().unwrap().iter().map(|(p, (kx, n))| json!({"peer": p, "key_exchange": kx, "post_quantum": kx.contains("MLKEM"), "calls": n})).collect())
    }
    pub fn config_json(&self) -> Value {
        let s = self.snap();
        json!({"config": s.raw, "defaults": {"latencyMs": s.defaults.latency_ms, "jitterMs": s.defaults.jitter_ms, "errorRate": s.defaults.error_rate, "generate": s.defaults.generate, "streamCount": s.defaults.stream_count, "streamIntervalMs": s.defaults.stream_interval_ms},
            "config_file": self.opts.config_path, "hot_reload": self.opts.config_path.is_some() && !self.opts.no_watch, "last_reload_ms": *self.last_reload.lock().unwrap(),
            "policy": self.policy.name(), "seed": if self.seeded { json!(self.seed) } else { Value::Null }, "chaos": self.chaos,
            "backend": {"grpc": self.backend.is_some(), "http": self.http.base}, "record": self.recorder.as_ref().map(|r| r.dir()), "replay": self.replay.as_ref().map(|r| r.dir.clone()), "forward_headers": s.forward_headers,
            "started_ms": self.started_ms})
    }
}

fn msgs_stream(items: Vec<Bytes>, interval: Duration) -> MsgStream {
    if interval.is_zero() { return stream::iter(items.into_iter().map(Ok)).boxed(); }
    stream::unfold((items.into_iter(), true), move |(mut it, first)| async move {
        let n = it.next()?;
        if !first { tokio::time::sleep(interval).await; }
        Some((Ok(n), (it, false)))
    }).boxed()
}

fn loose_eq(a: &Value, b: &Value) -> bool {
    if a == b { return true; }
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::Array(_), _) | (Value::Object(_), _) | (_, Value::Array(_)) | (_, Value::Object(_)) => false,
        _ => { let s = |v: &Value| match v { Value::String(s) => s.clone(), o => o.to_string() }; s(a) == s(b) }
    }
}
fn cond_ok(full: &Value, path: &str, c: &Cond) -> bool {
    let got = lookup(full, path);
    match c {
        Cond::Eq(v) => match got { Some(g) => loose_eq(g, v), None => v.is_null() },
        Cond::Re(r) => match got { Some(Value::String(s)) => r.is_match(s), Some(Value::Number(n)) => r.is_match(&n.to_string()), Some(Value::Bool(b)) => r.is_match(&b.to_string()), _ => false },
    }
}

// ---- call bookkeeping ------------------------------------------------------------------------------------------
pub struct Info { mode: &'static str, via: Option<&'static str>, upstream: Option<Upstream>, req: Value, compact: Value, req_set: bool }

pub struct Pending { eng: Arc<Engine>, mi: Arc<MInfo>, peer: String, kx: String, deadline: Option<Instant>, start: Instant, info: Arc<Mutex<Info>>, resp: Vec<Value>, nresp: usize, done: bool, id: u64 }
impl Pending {
    fn on_msg(&mut self, b: &Bytes) { self.nresp += 1; if self.resp.len() < 100 { if let Some(v) = Engine::out_json(&self.mi, b) { self.resp.push(v); } } }
    fn finish(&mut self, s: &Status) {
        if self.done { return; }
        self.done = true;
        let ms = self.start.elapsed().as_millis() as u64;
        let info = self.info.lock().unwrap();
        let st = &self.eng.state[&self.mi.path];
        if s.code != 0 { st.errors.fetch_add(1, Ordering::Relaxed); }
        let response = if self.mi.server_streaming() { Value::Array(self.resp.clone()) } else { self.resp.first().cloned().unwrap_or(Value::Null) };
        let rec = json!({"id": self.id, "ts": now_ms(), "method": self.mi.path, "kind": format!("{:?}", self.mi.kind), "mode": info.mode, "peer": self.peer, "key_exchange": self.kx, "post_quantum": self.kx.contains("MLKEM"),
            "request": info.req, "response": response, "response_messages": self.nresp, "status": {"code": s.code, "name": code_name(s.code), "message": s.message}, "latency_ms": ms,
            "upstream": info.upstream.as_ref().map(|u| json!({"url": u.url, "http_status": u.status, "key_exchange": u.key_exchange, "post_quantum": u.key_exchange.contains("MLKEM"), "ms": u.ms}))});
        { let mut c = self.eng.calls.lock().unwrap(); if c.len() >= 2000 { c.pop_front(); } c.push_back(rec); }
        if let (Some(r), Some(via)) = (&self.eng.recorder, info.via) {
            if info.req_set && matches!(self.mi.kind, Kind::Unary | Kind::ServerStream) { r.write(&self.mi.path, self.mi.server_streaming(), &info.req, &info.compact, &self.resp, s, ms, via, info.upstream.as_ref()); }
        }
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        if !self.done {
            let late = self.deadline.map(|d| Instant::now() >= d).unwrap_or(false);
            let s = if late { Status::new(code::DEADLINE_EXCEEDED, "deadline exceeded") } else { Status::new(code::CANCELLED, "client went away") };
            self.finish(&s);
        }
    }
}

struct Tee { inner: MsgStream, pend: Option<Pending> }
impl Stream for Tee {
    type Item = Result<Bytes, Status>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let r = self.inner.poll_next_unpin(cx);
        match &r {
            Poll::Ready(Some(Ok(b))) => { if let Some(p) = self.pend.as_mut() { p.on_msg(b); } }
            Poll::Ready(Some(Err(s))) => { if let Some(mut p) = self.pend.take() { p.finish(s); } }
            Poll::Ready(None) => { if let Some(mut p) = self.pend.take() { p.finish(&Status::new(0, "")); } }
            Poll::Pending => {}
        }
        r
    }
}

// ---- serving -------------------------------------------------------------------------------------------------------
pub struct SimServer { pub addr: SocketAddr, pub admin_addr: Option<SocketAddr>, pub ca: Option<String>, pub engine: Arc<Engine>, running: Running, bg: CancellationToken }
impl SimServer {
    pub async fn stop(self) { self.bg.cancel(); self.running.stop().await; }
    pub async fn wait(self) { self.running.wait().await; self.bg.cancel(); }
    pub fn shutdown(&self) { self.running.shutdown(); }
}

fn event_reload(r: &Result<()>) {
    match r { Ok(()) => event(json!({"ts": now_ms(), "event": "config_reloaded"})), Err(e) => event(json!({"ts": now_ms(), "event": "config_reload_failed", "error": e.to_string(), "note": "keeping the previous configuration"})) }
}

/// Starts the gRPC listener with the simulated services added to b (echo/limits/backends configured by the caller).
pub async fn serve(b: GrpcServerBuilder, opts: SimOpts, lo: ListenOpts) -> Result<SimServer> {
    let mut opts = opts;
    if opts.policy.is_none() { opts.policy = Some(lo.policy); }
    let engine = Engine::new(opts)?;
    let server = engine.install(b).build()?;
    let admin_req = engine.opts.admin.clone().or_else(|| effective(&engine.opts).ok().and_then(|c| c.0.admin));
    let running = start(server, lo.clone()).await?;
    let bg = CancellationToken::new();
    for l in engine.summary() { eprintln!("{l}"); }
    if let Some(path) = engine.opts.config_path.clone() {
        if !engine.opts.no_watch {
            let (eng, bg2) = (engine.clone(), bg.clone());
            tokio::spawn(async move {
                let hash = |p: &str| std::fs::read(p).map(|b| { use std::hash::{Hash, Hasher}; let mut h = std::collections::hash_map::DefaultHasher::new(); b.hash(&mut h); h.finish() }).ok();
                let mut last = hash(&path);
                loop {
                    tokio::select! { _ = bg2.cancelled() => break, _ = tokio::time::sleep(Duration::from_millis(200)) => {} }
                    let now = hash(&path);
                    if now.is_some() && now != last { last = now; let r = eng.reload(); event_reload(&r); }
                }
            });
        }
    }
    let mut admin_addr = None;
    if let Some(a) = admin_req {
        let acceptor = super::admin::acceptor_for(&a, engine.opts.admin_tls, &lo, engine.policy)?;
        admin_addr = Some(super::admin::start(engine.clone(), &a, acceptor, bg.clone()).await?);
    }
    Ok(SimServer { addr: running.addr, admin_addr, ca: running.ca.clone(), engine, running, bg })
}
