# Reproducible WASM builds

`zenv_wasm.wasm` is ZenV's Rust cryptographic core, as the web app uses it. Its build is reproducible: the same source and the same Rust version give the same file, byte for byte. You can use that to check that the hosted app runs the code in this repository.

## Check it yourself

You need git, Node.js 22+, and Rust with the `wasm32-unknown-unknown` target. This builds the core twice, in two separate folders, and compares the SHA-256 of both files:

```bash
npm run verify:reproducible-wasm
```

CI runs the same check on every pull request, and compares the result with the file that CI itself built.

To check the hosted file, pass it to the script:

```bash
curl -fLo /tmp/live.wasm https://ashroxy.github.io/zenv/zenv_wasm.wasm
npm run verify:reproducible-wasm -- /tmp/live.wasm
```

Check out the commit the site was deployed from first, and use the Rust version it was built with. If yours is different, the script says so and names the commit of the compiler that built the file. This proves only that the WASM file matches. It says nothing about the JavaScript and HTML around it, or about what the site will serve next time.

## What changes the file

| What | Does the hash change? |
| :--- | :--- |
| Folder of the source, or of the target directory | No |
| Number of parallel build jobs | No |
| Time of the build | No |
| Cargo's home folder | **Yes**, unless it is remapped |
| Rust version | **Yes** |

**Cargo's home folder.** Panic messages name the source files of dependencies, such as `/home/runner/.cargo/registry/src/.../argon2-0.5.3/src/lib.rs`. A build by another user would therefore differ. The script passes `--remap-path-prefix`, so that the file has the path of GitHub's runners wherever it is built.

**Rust version.** The workflows install the current stable Rust, which changes about every six weeks. A new release can change the hash without any change in this repository.

Dependencies cannot change unnoticed, because the script builds with `--locked`, which keeps to `Cargo.lock`.

This was tested on Linux. On Windows, paths in the file use `\`, so a build there may not match the hosted file.
