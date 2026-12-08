# Submitting this codelab to qnx/codelabs

`markdown/qnx-safety-supervisor-untrusted-ai/` is generated from `../CODELAB.md` by `scripts/export_codelab.py`, in the format `qnx/codelabs` uses (claat markdown with the metadata block from `markdown/markdown-template.md`).

```bash
gh repo fork qnx/codelabs --clone && cd codelabs
git checkout -b qnx-safety-supervisor-untrusted-ai
cp -r ../pulseguard-rt/codelab/qnx-codelabs/markdown/qnx-safety-supervisor-untrusted-ai markdown/
claat export -f html -o docs ./markdown/qnx-safety-supervisor-untrusted-ai/qnx-safety-supervisor-untrusted-ai.md
node generate-codelabs.js && node --test 'test/*.test.js'
git add markdown docs && git commit -m "Add codelab: 1 kHz safety loop with an untrusted AI on QNX 8.0"
git push -u origin HEAD && gh pr create --repo qnx/codelabs --fill
```
