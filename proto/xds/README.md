# xds protos

ORCA load reporting protos from [cncf/xds](https://github.com/cncf/xds), commit [`dba9d589`](https://github.com/cncf/xds/tree/dba9d589def2cd10099a3a64887d859188c2f57a):

- [`xds/data/orca/v3/orca_load_report.proto`](https://github.com/cncf/xds/blob/dba9d589def2cd10099a3a64887d859188c2f57a/xds/data/orca/v3/orca_load_report.proto)
- [`xds/service/orca/v3/orca.proto`](https://github.com/cncf/xds/blob/dba9d589def2cd10099a3a64887d859188c2f57a/xds/service/orca/v3/orca.proto)

Changes from upstream:

- `go_package` points to this module.
- `validate.proto` import and `(validate.rules)` annotations are removed, to avoid the protoc-gen-validate dependency.

To update, download the files from a newer commit, apply the same changes, and run `make generate-proto`.
