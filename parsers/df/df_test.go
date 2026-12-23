package df

import "testing"

func TestBlocks(t *testing.T) {
	rows, err := Parse([]byte("Filesystem     1K-blocks    Used Available Use% Mounted on\ntmpfs            1000000       0   1000000   0% /run\n"))
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	fs := rows[0]
	if fs.Size != nil || fs.Blocks1K == nil || *fs.Blocks1K != 1000000 || fs.Used == nil || *fs.Used != 0 {
		t.Fatalf("%+v", fs)
	}
}
