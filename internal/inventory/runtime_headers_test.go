package inventory

import (
	"strings"
	"testing"
)

const pythonHeaderFixture = `#define PY_RELEASE_LEVEL_FINAL 0xF
#define PY_MAJOR_VERSION 3
#define PY_MINOR_VERSION 12
#define PY_MICRO_VERSION 10
#define PY_RELEASE_LEVEL PY_RELEASE_LEVEL_FINAL
#define PY_RELEASE_SERIAL 0
#define PY_VERSION "3.12.10"
`
const nodeHeaderFixture = `#ifndef SRC_NODE_VERSION_H_
#define SRC_NODE_VERSION_H_
#define NODE_MAJOR_VERSION 22
#define NODE_MINOR_VERSION 16
#define NODE_PATCH_VERSION 0
#define NODE_VERSION_IS_RELEASE 1
#ifndef NODE_TAG
# if NODE_VERSION_IS_RELEASE
#  define NODE_TAG ""
# else
#  define NODE_TAG "-pre"
# endif
#else
# define NODE_EXE_VERSION NODE_STRINGIFY(NODE_TAG)
#endif
#endif
`

func TestRuntimeHeadersRequireExactFinalUnambiguousVersion(t *testing.T) {
	for _, tc := range []struct{ name, component, data, want string }{
		{"python", "python", pythonHeaderFixture, "3.12.10"},
		{"node-default-conditional-tag", "nodejs", nodeHeaderFixture, "22.16.0"},
		{"python-dev", "python", strings.Replace(pythonHeaderFixture, `"3.12.10"`, `"3.12.10+"`, 1), ""},
		{"python-conflict", "python", strings.Replace(pythonHeaderFixture, "PY_MICRO_VERSION 10", "PY_MICRO_VERSION 11", 1), ""},
		{"python-duplicate", "python", pythonHeaderFixture + "#define PY_MICRO_VERSION 10\n", ""},
		{"python-conditional", "python", "#if 0\n" + pythonHeaderFixture + "#endif\n", ""},
		{"node-dev", "nodejs", strings.Replace(nodeHeaderFixture, "IS_RELEASE 1", "IS_RELEASE 0", 1), ""},
		{"node-tag", "nodejs", strings.Replace(nodeHeaderFixture, `NODE_TAG ""`, `NODE_TAG "-custom"`, 1), ""},
		{"node-override", "nodejs", "#define NODE_TAG custom\n" + nodeHeaderFixture, ""},
		{"node-undef", "nodejs", nodeHeaderFixture + "#undef NODE_PATCH_VERSION\n", ""},
		{"node-conditional", "nodejs", strings.Replace(nodeHeaderFixture, "#define NODE_MINOR_VERSION 16", "#if 0\n#define NODE_MINOR_VERSION 16\n#endif", 1), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := runtimeHeaderVersion(tc.component, []byte(tc.data))
			if got != tc.want || (err == nil) != (tc.want != "") {
				t.Fatalf("got=%q err=%v want=%q", got, err, tc.want)
			}
		})
	}
}

func TestRuntimeHeaderComesFromCorePrefix(t *testing.T) {
	prefix, header := runtimeHeaderPath("python", "/opt/other/lib/libpython3.12.so.1.0", "3.12.10", true)
	if prefix != "/opt/other" || header != "/opt/other/include/python3.12/patchlevel.h" {
		t.Fatal(prefix, header)
	}
	_, header = runtimeHeaderPath("python", "/usr/lib/x86_64-linux-gnu/libpython3.12.so.1.0", "3.12.10", true)
	if header != "" {
		t.Fatal("invented nonstandard install prefix", header)
	}
	_, header = runtimeHeaderPath("nodejs", "/opt/node/bin/node", "22.16.0", false)
	if header != "/opt/node/include/node/node_version.h" {
		t.Fatal(header)
	}
}
