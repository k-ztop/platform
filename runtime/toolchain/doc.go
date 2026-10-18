// Package toolchain validates and bundles policies (M5 validation, M6
// simulation and decision replay are delegated here by the management server,
// boundary rule B2). The decision core is package policy (shared with the PDP);
// the management server runs cmd/ztop-policytool as a process (MS-6, KR-7 draft).
package toolchain
