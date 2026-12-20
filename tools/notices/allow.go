package main

// allowed holds every licence a linked module may carry, with the reason.
// Each one is permissive: its terms let zoyya ship the code under the
// AGPL-3.0 and under the commercial licence, as long as the notices file
// keeps the copyright lines and the licence text.
//
// Adding an id here is a policy change: say why in the pull request.
var allowed = map[string]string{
	"MIT":          "permissive; compatible with AGPL-3.0 and a commercial licence",
	"Apache-2.0":   "permissive with a patent grant; compatible with AGPL-3.0 and a commercial licence; its NOTICE file is kept",
	"BSD-2-Clause": "permissive; compatible with AGPL-3.0 and a commercial licence",
	"BSD-3-Clause": "permissive; compatible with AGPL-3.0 and a commercial licence",
	"ISC":          "permissive; compatible with AGPL-3.0 and a commercial licence",
	idPublicDomain: "no condition; taken only from the reviewed public domain dedication of the SQLite source (reviewed.go), never from a template",
}

func allowedLicence(id string) bool {
	_, ok := allowed[id]
	return ok
}
