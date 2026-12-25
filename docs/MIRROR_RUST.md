# Rust Git mirror verifier (exact full tree, Linux only)

This replaces the earlier Python verifier entirely. Do not introduce Python
CI/test harnesses. Linux descriptor-relative openat with O_NOFOLLOW and
O_DIRECTORY rejects symlink leaves and parent directories. No external
Rust crates or privileged GitHub credentials are required.

The manifest is raw, NUL-delimited output of git ls-tree -rz HEAD, **not JSON**.
The change in format is intentional: all tracked Git blobs/modes/paths and
the object format are bound byte-for-byte to the immutable checkout; partial
manifests are rejected. Export into a path OUTSIDE the repository so the
working tree stays clean:

    rustc --edition=2021 -D warnings tools/mirror_guard.rs -o /tmp/attoxp_mirror_guard
    /tmp/attoxp_mirror_guard export > /tmp/attoxp-source-tree.bin
    sha256sum /tmp/attoxp-source-tree.bin

Transmit the SHA-256 digest out-of-band from the trusted source operator.
Reconstruct the exact source tree through an authorized private carrier,
without copying credentials. In the carrier checkout run:

    /tmp/attoxp_mirror_guard verify /tmp/attoxp-source-tree.bin --expected-sha256 TRUSTED_64_HEX

The verifier requires an identical complete HEAD tree, a clean index/working
tree, matching Git OIDs for working-tree bytes, no symlinked tracked files or
parent components, and no executable-mode drift. It also checks metadata
before/after each read to detect concurrent edits. Each file is capped at
32 MiB and manifests at 4 MiB; exceeding the cap fails closed.

Run Rust test and mutation witnesses:

    rustc --edition=2021 -D warnings --test tools/mirror_guard.rs -o /tmp/mirror_tests
    /tmp/mirror_tests

This is **source-only provenance/admission**; it does not prove runner trust,
compiler-produced guest execution, native ABI parity, simulator/physical device
behavior, or independent PR approval. The trusted operator must bind the
manifest digest to the original source PR head out of band.

Security limits: root checkout path is trusted; an attacker with concurrent
write access may mutate a file after verification. Build in an immutable
workspace or repeat checks at execution. Commands invoke locally installed
git and sha256sum with the runner-controlled PATH; never run privileged
tokens in an untrusted PR checkout.
