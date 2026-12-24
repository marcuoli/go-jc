// Package df exposes typed filesystem observations for archive consumers.
package df

import (
	"github.com/marcuoli/go-jc"
)

// Filesystem keeps missing values distinct from zero. Block counts retain
// the unit in the header. Human-readable sizes are converted to bytes.
type Filesystem struct {
	Inodes            *string `json:"inodes"`
	InodesUsed        *uint64 `json:"iused"`
	InodesFree        *uint64 `json:"ifree"`
	InodeUse          *string `json:"iuse%"`
	InodesUsedPercent *int    `json:"iused_percent"`
	Filesystem        string  `json:"filesystem"`
	MountedOn         string  `json:"mounted_on"`
	Size              *uint64 `json:"size"`
	Blocks1K          *uint64 `json:"1k_blocks"`
	Blocks512         *uint64 `json:"512_blocks"`
	Used              *uint64 `json:"used"`
	Available         *int64  `json:"available"`
	UsePercent        *int    `json:"use_percent"`
	CapacityPercent   *int    `json:"capacity_percent"`
}

func Parse(input []byte) ([]Filesystem, error) {
	r, err := jc.Parse("df", input)
	if err != nil {
		return nil, err
	}
	var rows []Filesystem
	err = r.Decode(&rows)
	return rows, err
}
