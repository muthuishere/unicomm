# unicomm: post-quantum by default, your call per endpoint

unicomm is a communication library. https, websockets, http/3, and whatever transport comes next. post-quantum tls is one of its capabilities, not the whole point.

the question we had to answer: should pq be mandatory? we tried that. it is clean, but it breaks the moment a real client shows up on an old openssl. a library people actually use has to talk to the world as it is.

so the policy is configurable, per client, per server listener, per request.

## the four policies

- hybrid, the default. offers x25519mlkem768 first, falls back to classical if the peer can't do it. every response says which one you got. nothing is silent.
- pq-required. hybrid ml-kem or nothing. a classical peer is an error with a code and a hint, never a quiet downgrade.
- cnsa2. ml-kem-1024, aes-256-gcm only, p-384 or ml-dsa-87 signatures. for people who have to answer to nsa guidance. tcp only for now.
- classical. explicit opt-in, for legacy systems and benchmarks.

## why hybrid is the default

traffic recorded today can be decrypted later. most current browsers, cloudflare, openssl 3.5 and go 1.24 already negotiate x25519mlkem768, so hybrid gets you pq for most real traffic for free. the rest still connects, and you can see exactly who did not, in the response and in metrics.

when the data matters, set pq-required on that endpoint. that is the line we won't cross: if you asked for pq, you get pq or an error.

## what we did not do

no custom crypto. rustls and aws-lc-rs do the work. one rust core, one c abi, five bindings: go, python, typescript, c#, java, same shape in each.

## where it stands

prototype. tests pass on mac and linux, windows isn't building yet. no independent audit, no published benchmarks, no government certification. cnsa 2.0 is a profile we align with, not a stamp we hold.

next: windows build, a load balancer that keeps the policy end to end, an interop matrix, benchmarks, an external audit.
