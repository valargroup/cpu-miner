# CPU Miner

`cpu-miner` is a native Zcash Equihash `(200, 9)` CPU miner for pools that
implement [ZIP 301](https://zips.z.cash/zip-0301). It is intended for testnet,
development, and pool-connectivity checks; modern ASICs are vastly faster on
the production network.

The miner supports plaintext `stratum+tcp` endpoints. It handles common S-NOMP
behavior including targets and jobs sent before authorization, extra trailing
`mining.notify` fields, and non-standard rejection responses.

## Install

Install Xcode Command Line Tools on macOS:

```sh
xcode-select --install
```

Then install from crates.io:

```sh
cargo install cpu-miner
```

Or build from source:

```sh
git clone https://github.com/valargroup/cpu-miner.git
cd cpu-miner
cargo build --release --locked
```

The bundled Tromp solver is C code compiled by Cargo. It does not need a
separate Equihash library on either Apple Silicon or Intel Macs.

Verify the local solver before connecting:

```sh
cpu-miner --benchmark
```

One solver worker uses about 144 MB of RAM and one CPU core. Start with one
thread, then increase `--threads` while watching memory pressure and thermals.

## Mine

```sh
cpu-miner \
  --server stratum+tcp://pool.example:3334 \
  --user tYourTestnetAddress.mac \
  --password x \
  --threads 4
```

Arguments can also be supplied through environment variables:

```sh
export CPU_MINER_SERVER=stratum+tcp://127.0.0.1:3334
export CPU_MINER_USER=tYourTestnetAddress.mac
export CPU_MINER_PASSWORD=x
export CPU_MINER_THREADS=4
cpu-miner
```

The miner logs job changes, solution rate, and accepted, rejected, or stale
share counts. It never logs the worker password. Press Ctrl-C for a graceful
shutdown.

## Protocol limits

- ZIP-301 over plaintext TCP only; `stratum+ssl` is rejected.
- Zcash header version 4 and Equihash `(200, 9)` only.
- The pool controls `NONCE_1`; the miner partitions the remaining nonce bytes
  across workers.
- Pool messages are limited to 64 KiB and all external I/O has timeouts.
- Session resumption is not implemented; reconnects always subscribe and
  authorize again.

## Troubleshooting

- **Authorization rejected:** verify the worker format and password required by
  the pool.
- **No accepted shares:** use a low-difficulty CPU port and confirm the pool
  sends `mining.set_target`.
- **Frequent stale shares:** check latency and job refresh frequency. Every new
  job cancels the previous CPU work.
- **Compiler not found on macOS:** rerun `xcode-select --install`, then open a
  new shell.
- **High memory or temperatures:** reduce `--threads`; each worker owns a
  separate Tromp solver allocation.

## License

Licensed under the MIT license.
