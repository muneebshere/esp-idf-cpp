## Summary

<!-- Describe what this PR adds, fixes, or changes. -->

## Affected Component(s) & Verification Tier

<!-- Mark the verification level you actually ran. Do NOT claim hardware parity for compile-only S1 targets. -->
- [ ] `HIL-verified [S0]` (physical classic `esp32`)
- [ ] `Compile-verified [S1]` (`esp32s2` / `esp32s3` strict GCC `-std=gnu++26`)
- [ ] `QEMU-verified` (`qemu-xtensa`)

## Checklist

- [ ] No exceptions (`throw`/`try`/`catch`), RTTI (`dynamic_cast`/`typeid`), or `<iostream>`/`<format>` bloat introduced
- [ ] Fallible APIs return `[[nodiscard]] idf_cpp::Result<T>` / `Status` (or convertible domain error)
- [ ] ISR paths use non-virtual `IsrCallback` + `IDF_CPP_IRAM_ATTR` (no Flash vtables or heap alloc in IRAM)
- [ ] `idf.py build` passes cleanly
- [ ] `python tools/lint_charter.py --profile repo` passes
- [ ] Tier-A header contracts and Tier-B `docs/api/<domain>.md` updated (if public API changed)
- [ ] Mirrored Unity tests added/updated under `main/`
- [ ] Commits are GPG/SSH-signed (`git commit -S`)
