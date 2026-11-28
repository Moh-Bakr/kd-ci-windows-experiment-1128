package github

import "testing"

func TestExistingPathMutationRights(t *testing.T) {
	for _, right := range []uint32{0x2, 0x4} {
		if pathMutationRights(true)&right != 0 {
			t.Fatal("create-only directory right rejects protected child")
		}
		if pathMutationRights(false)&right == 0 {
			t.Fatal("file write right admitted")
		}
	}
	for _, right := range []uint32{0x40, 0x10000, 0x40000, 0x80000, 0x10000000, 0x40000000} {
		if pathMutationRights(true)&right == 0 {
			t.Fatal("directory replacement right admitted")
		}
	}
}

func TestTrustedWindowsPrincipal(t *testing.T) {
	const current = "S-1-5-21-1000-2000-3000-1001"
	for _, allowed := range []string{
		current,
		"S-1-5-18",
		"S-1-5-32-544",
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
	} {
		if !isTrustedWindowsPrincipal(allowed, current) {
			t.Fatalf("expected trusted principal %q to be admitted", allowed)
		}
	}
	for _, refused := range []string{
		"",
		"S-1-1-0",
		"S-1-5-11",
		"S-1-5-32-545",
		"S-1-3-0",
		"S-1-5-21-1000-2000-3000-1002",
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478465",
	} {
		if isTrustedWindowsPrincipal(refused, current) {
			t.Fatalf("expected untrusted principal %q to be refused", refused)
		}
	}
	if isTrustedWindowsPrincipal("", "") {
		t.Fatal("empty SID must never be admitted even when current user SID is empty")
	}
}
