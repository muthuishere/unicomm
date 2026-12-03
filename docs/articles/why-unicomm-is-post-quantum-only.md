# why unicomm is post-quantum only

most of the web already offers a post-quantum key exchange. chrome, firefox, safari, cloudflare, openssl 3.5, go 1.24. the client side is mostly done. the server side and the libraries people actually call are not.

so unicomm takes one position: if the other side cannot do a post-quantum key exchange, we don't talk to it. no prefer mode, no fallback, no flag to turn it off.

## why now

traffic recorded today can be decrypted later. that is the whole harvest-now-decrypt-later problem, and it does not wait for a quantum computer to exist.

on 1 december 2026 the nsa told owners and vendors to move to post-quantum now: tls 1.3, ml-kem key exchange, p-384 or rsa-3072 roots as a stopgap, ml-dsa for signatures, and no non-pq defaults left in place. the same week a joint statement said ai models had found new results against some cryptography in use. their assessment is that it is not an immediate, widespread threat. fine. i would rather not bet on that.

## what we built

- one rust core on rustls and aws-lc-rs. no custom crypto.
- default profile: x25519mlkem768 (rfc 10024), tls 1.3 only, aes-256 first.
- cnsa2 profile: ml-kem-1024, aes-256-gcm only, ml-dsa-87 leaf.
- p-384 local ca, a cli that installs trust on mac, linux and windows, and a curl-like client that fails if the connection is not pq.
- one c abi, five bindings: go, python, typescript, c#, java. same shape everywhere: get a url, get back the protocol, the key exchange and the cipher. a classical peer is an error with a code and a hint, never a silent downgrade.
- a cbom inventory command and ml-dsa-87 release signing.

## what it is not

it is a prototype. tests pass on mac and linux, windows is not building yet. nobody independent has audited it. there are no published benchmarks. it is not certified by any government; cnsa 2.0 is a target we align with, not a stamp we have.

## why mandatory

a default can be ignored. a fallback becomes the path attackers push you onto. if pq is optional, nobody turns it on, and nobody notices when it is off. making it the only option is the product.

next: windows build, a load balancer that keeps pq end to end, an interop matrix, benchmarks, and an external audit.
