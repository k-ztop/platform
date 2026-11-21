module github.com/k-ztop/platform/runtime/providerkit

go 1.27

toolchain go1.27.4

require (
	github.com/k-ztop/spec/gen/go v0.0.0
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	go.yaml.in/yaml/v3 v3.0.5
	google.golang.org/grpc v1.85.0
	google.golang.org/protobuf v1.36.12
)

require (
	golang.org/x/net v0.60.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/text v0.42.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260817212433-ac3dfec99bb1 // indirect
)

// Generated spec models (B5, RT-01), copied by specgen/sync-go.sh (receiving plan V).
replace github.com/k-ztop/spec/gen/go => ../../specgen/go
