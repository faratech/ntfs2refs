# Earlier designs, experiments and builds

The records of how ntfs2refs was designed and tested are in the tag
[`archive/docs-0.1.0`](https://github.com/faratech/ntfs2refs/tree/archive/docs-0.1.0/docs/history), not in the tree: about 190 design notes and
lab results, the research notes, the completion tracker, and the long forms of
the guide, the performance record and the lab guide.

```
git show archive/docs-0.1.0:docs/history/README.md     # the list of them
git checkout archive/docs-0.1.0 -- docs/history        # the documents themselves
```

None of them describes the current tool. For that, read the
[README](../../README.md), the [guide](../cli-workflow.md), the
[feature matrix](../feature-matrix.md) and the [recovery matrix](../recovery-matrix.md).
Words such as "current" and "pending" in them are of their date. The records
under `evidence/` cite these documents by the path they had when they were
written, `docs/<name>.md` or `docs/history/<name>.md`. Those records are
evidence and are not edited.

Two documents stay here because the source cites them:

| Last changed | Document | Title |
|---|---|---|
| 2026-11-11 | [release-0.0.1-alpha.md](release-0.0.1-alpha.md) | 0.0.1-alpha: release and qualification |
| 2026-12-01 | [refs-zone-soft-reserve.md](refs-zone-soft-reserve.md) | The zone ReFS keeps at the start of a volume is a reserve, not a closed area |
