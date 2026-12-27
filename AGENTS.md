# AGENTS.md

- Spike/experimental only. Blood is pre-alpha (0.0.24 tested); TLS/crypto unaudited.
- No production, no real secrets, no deploy/publish beyond this repo without Rizky approval.
- Never point this at the live mailbox (mailbox.rizeva.my.id) or its data/secrets; dummy token only.
- Pin toolchain version in README when changed; `blood check` + smoke (healthz, 401, post->read) before commit.
- Review gate 95/100 for PR merges (max 10 turns); deploy/publish/spend/secret = Rizky.
