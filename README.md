# ticketbench

This project is used to benchmark and compare the performance of `OpenSSL` and `libsodium` on common cryptographic operations:

- `ed25519`: signing / verification
- `ChaCha20-Poly1305 (IETF AEAD)`: encryption / decryption

> [!NOTE]
>
> `ed25519` is a **_SIGNATURE_** algorithm (for integrity and authentication)
> and does not provide "encryption/decryption". If you want to look at
> "encryption speed", you need to benchmark symmetric/asymmetric encryption
> algorithms separately.

## Benchmark Environment

Results below were obtained on the following system configuration:

| Component | Specification                 |
| --------- | ----------------------------- |
| CPU       | AMD Ryzen 9 7945HX (16 cores) |
| Memory    | 46 GB RAM                     |
| OS        | Debian GNU/Linux (forky/sid)  |
| Kernel    | 6.9.12-x64v4-xanmod1          |

> [!NOTE]
>
> For production workloads, run benchmarks on your target hardware to ensure
> accurate performance estimates for your specific environment.

![`ed25519_sign` benchmark results lines plot](./result/ed25519_sign/report/lines.svg)

![`ed25519_verify` benchmark results lines plot](./result/ed25519_verify/report/lines.svg)

![`aead_chacha20poly1305_decrypt` benchmark results lines plot](./result/aead_chacha20poly1305_decrypt/report/lines.svg)

![`aead_chacha20poly1305_encrypt` benchmark results lines plot](./result/aead_chacha20poly1305_encrypt/report/lines.svg)

## License

MIT
