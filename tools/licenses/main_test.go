package main

import (
	"strings"
	"testing"
)

func TestDetectRefuses(t *testing.T) {
	mit := "Copyright (c) 2020 A\n\nPermission is hereby granted, free of charge, to any person obtaining a copy"
	bsd := "Copyright (c) 2020 A\n\nRedistribution and use in source and binary forms, with or without\nmodification, are permitted. Neither the name of A"
	mpl := "Mozilla Public License Version 2.0\n\n1.12. \"Secondary License\"\n    means either the GNU General Public License, Version 2.0, the GNU\n    Lesser General Public License, Version 2.1, the GNU Affero General\n    Public License, Version 3.0, or any later versions of those\n    licenses.\n"
	for _, c := range []struct{ name, text, want string }{
		{"MIT", mit, "MIT"},
		{"BSD-3", bsd, "BSD-3-Clause"},
		{"MPL naming GNU licenses as secondary", mpl, "MPL-2.0"},
		{"MPL with CRLF", strings.ReplaceAll(mpl, "\n", "\r\n"), "MPL-2.0"},
		{"Apache + Commons Clause", "Apache License\nVersion 2.0\n\n\"Commons Clause\" License Condition v1.0 ... the right to Sell the Software.", ""},
		{"BUSL changing to Apache", "Business Source License 1.1\n\nChange License: Apache License, Version 2.0", ""},
		{"SSPL", "Server Side Public License\nVERSION 1, OCTOBER 16, 2018", ""},
		{"MIT next to GPL code", mit + "\n\nThis file also contains code under the GNU General Public License v2.", ""},
		{"LGPL", "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 3", ""},
		{"non-commercial", mit + "\nFor non-commercial use only.", ""},
		{"unknown", "All rights reserved.", ""},
	} {
		if got := detect(c.text); got != c.want {
			t.Errorf("%s: detect = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFileNotice(t *testing.T) {
	line := "// Copyright (c) 2014 - Someone\r\n//\r\n// Redistribution and use in source and binary forms\r\n\r\n// Package scram.\r\npackage scram\r\n"
	if got, want := fileNotice(line), "Copyright (c) 2014 - Someone\n\nRedistribution and use in source and binary forms"; got != want {
		t.Errorf("line comment: %q, want %q", got, want)
	}
	block := "package edge\n\n// This code has been adapted from: https://example.com\n\n/*\n\nThe MIT License (MIT)\n\nCopyright © 2013 Someone\n\nPermission is hereby granted, free of charge\n\n*/\n\nconst x = 1\n"
	if got := fileNotice(block); !strings.HasPrefix(got, "The MIT License (MIT)") || !strings.HasSuffix(got, "free of charge") {
		t.Errorf("block comment: %q", got)
	}
	if got := fileNotice("package x\n\n// Package x does things.\n"); got != "" {
		t.Errorf("no notice: %q", got)
	}
}

func TestBelow(t *testing.T) {
	got := below("/m/root/a/b", "/m/root")
	if len(got) != 2 {
		t.Fatalf("below: %v", got)
	}
	if len(below("/m/root", "/m/root")) != 0 || len(below("/m/rootx/a", "/m/root")) != 0 {
		t.Error("below went outside the module")
	}
}
