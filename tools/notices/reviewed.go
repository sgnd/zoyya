package main

import (
	"crypto/sha256"
	"encoding/hex"
)

// A reviewed file is a licence-like file that no template can match, read by
// hand once. It is known by its module, its path in the module and the
// SHA-256 of its exact bytes, so a new version of the file, with other text,
// is not known and fails the check until someone reads it again.
//
// A reviewed file adds at most the id the table names for it: only the
// public domain dedication of SQLite adds one. A module whose only licence
// files are reviewed ones fails (readModule): it still needs a licence file
// the matcher reads.
type reviewedFile struct {
	module string
	file   string
	sha256 string
	note   string // what the file covers and whether that code is linked, shown in the notices
	// id is the licence the file adds, "" for none. Only an id on the allow
	// list may stand here, and only for the file read.
	id string
}

var reviewedFiles = []reviewedFile{
	{
		module: "modernc.org/sqlite",
		file:   "LICENSE-SQLITE",
		sha256: "8438c9c89b849131ead81d5435cb97fcf052df5b0b286dda8a2d4c29e6cb3fd0",
		note:   "SQLite's own public domain dedication. The SQLite C code, translated to Go, is linked. It sets no condition; it adds the id public-domain, which the allow list takes from this file alone. Its text is copied below in full.",
		id:     idPublicDomain,
	},
	{
		module: "modernc.org/sqlite",
		file:   "LICENSE-3RD-PARTY.md",
		sha256: "f4a00ade8f4057ab0ea49097d9c459df8559fcf10ca78da0c950343fb7428d37",
		note:   "An inventory of the third-party code behind the module, with the texts of every licence in its whole module graph. Those texts include MPL-2.0 (github.com/hashicorp/golang-lru/v2) and the names of the GNU licences inside it. The inventory lists that code as in the module graph and compiled into nothing, and it is not in the list of modules above. The code it lists as linked is MIT, BSD-3-Clause or public domain, and each linked module has its own entry here. No GPL, LGPL or AGPL code is linked. Its text is copied below in full, because it carries the notices of code that is linked.",
	},
	{
		module: "modernc.org/memory",
		file:   "LICENSE-LOGO",
		sha256: "5ae5bee3072a841376451b48d8cfcec7188e10543926d5870828d36c8a750dc5",
		note:   "A web address that names the source of the logo image in the module's README. The image is documentation, not code, and is not linked into any build. The file grants no licence, so it adds no licence id. Its text is copied below in full.",
	},
	{
		module: "modernc.org/libc",
		file:   "LICENSE-3RD-PARTY.md",
		sha256: "f597097efe3d97021f89170746bd3a0fb9a8b6fb26b82043ed68a4e0283bee6c",
		note:   "An inventory of the third-party code in the module: Go (BSD-3-Clause), musl libc (MIT, with parts under BSD-2-Clause and public domain), go-netdb (MIT) and nixpkgs (MIT). The musl code is translated to Go and linked with the module. The go-netdb code is copied into the module as the package modernc.org/libc/honnef.co/go/netdb, which is linked on macOS. The file holds no GPL, LGPL or AGPL text. Its text is copied below in full, because it carries the notices of code that is linked.",
	},
	{
		module: "github.com/cilium/ebpf",
		file:   "examples/headers/LICENSE.BSD-2-Clause",
		sha256: "6313108c23efffa36948f8b2cff1560a5935373b527b0e1a837cc77e6ed1bacd",
		note:   "The BSD-2-Clause text in the SPDX form of the Linux kernel, with a placeholder holder, beside the C headers of the module's examples (examples/headers). Those headers and the examples are not linked into any build of zoyya; zoyya's eBPF programs include no header. The module's own licence is the MIT file at its top. It adds no licence id. Its text is copied below in full.",
	},
}

// reviewedFor returns the reviewed entry for a file of a module, matched by
// the hash of the file's exact bytes.
func reviewedFor(module, file string, raw []byte) (reviewedFile, bool) {
	sum := sha256.Sum256(raw)
	h := hex.EncodeToString(sum[:])
	for _, r := range reviewedFiles {
		if r.module == module && r.file == file && r.sha256 == h {
			return r, true
		}
	}
	return reviewedFile{}, false
}
