package df

import "testing"

func TestBSDUnits(t *testing.T) {
	rows, err := Parse([]byte("Filesystem Size Used Avail Capacity iused ifree %iused Mounted on\nmap auto_home 2Gi 1Gi 0Bi 100% 40 0 100% /home\ndevfs 215k 215k 0B 100% 729 0 100% /dev\n"))
	if err != nil || len(rows) != 2 || rows[0].Filesystem != "map auto_home" || *rows[0].Size != 2147483648 || *rows[0].Available != 0 || *rows[1].Size != 215000 {
		t.Fatal(rows, err)
	}
}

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
