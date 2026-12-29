package jc

import (
	"context"
	"errors"
	"regexp"
	"strings"
)

var usbBus = regexp.MustCompile("^Bus (\\d+) Device (\\d+): ID (\\S+) *(.*)$")
var usbSpaces = regexp.MustCompile("  +")
var usbPort = regexp.MustCompile("^Port (\\d+): +(\\S+) *(.*)$")

func parseUSB(ctx context.Context, b []byte, o Options) (any, error) {
	if strings.HasPrefix(strings.TrimSpace(string(b)), "/:") {
		return nil, errors.New("only lsusb or lsusb -v are supported")
	}
	type level struct {
		indent int
		data   object
		name   string
	}
	var stack []level
	rows := []any{}
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if m := usbBus.FindStringSubmatch(s); m != nil {
			r := object{"bus": m[1], "device": m[2], "id": m[3], "description": m[4]}
			rows = append(rows, r)
			stack = []level{{-1, r, "bus"}}
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if s == "Report Descriptors:" || s == "** UNAVAILABLE **" {
			continue
		}
		if strings.HasPrefix(s, "Warning:") && len(stack) > 1 {
			for len(stack) > 1 && stack[len(stack)-1].name == "field" {
				stack = stack[:len(stack)-1]
			}
			field := object{}
			stack[len(stack)-1].data[s] = field
			stack = append(stack, level{indent + 1, field, "warning"})
			continue
		}
		if s == "HID Device Descriptor:" {
			indent = 6
		}
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		if len(stack) == 0 {
			continue
		}
		parent := stack[len(stack)-1]
		r := parent.data
		if parent.name == "warning" {
			if indent > parent.indent+1 {
				stack[len(stack)-1].indent = indent - 1
			}
			r["attributes"] = append(entries(r["attributes"]), s)
			continue
		}
		if parent.name == "field" {
			if indent > parent.indent+2 {
				stack[len(stack)-1].indent = indent - 1
			}
			r["attributes"] = append(entries(r["attributes"]), usbSpaces.ReplaceAllString(s, "  "))
			continue
		}
		if parent.name == "device_status" {
			r["description"] = s
			continue
		}
		if m := usbPort.FindStringSubmatch(s); m != nil {
			r["Port "+m[1]] = object{"value": m[2], "attributes": strings.Fields(m[3])}
			continue
		}
		if parent.name == "hub_port_status" {
			continue
		}
		if strings.HasPrefix(s, "Device Status:") {
			child := object{"value": strings.TrimSpace(s[len("Device Status:"):])}
			r["device_status"] = child
			stack = append(stack, level{indent, child, "device_status"})
			continue
		}
		if strings.HasSuffix(s, ":") && !strings.HasPrefix(s, "Device Firmware Upgrade ") {
			name, _, _ := strings.Cut(strings.TrimSuffix(s, ":"), " (")
			key := fieldKey(name)
			if parent.name == "bus" && key != "device_descriptor" && key != "device_qualifier" && key != "hub_descriptor" {
				continue
			}
			child := object{}
			if key == "configuration_descriptor" && obj(r[key]) != nil {
				child = obj(r[key])
			}
			if strings.HasSuffix(key, "interface_descriptor") || key == "endpoint_descriptor" {
				r[key+"s"] = append(entries(r[key+"s"]), child)
			} else {
				r[key] = child
			}
			stack = append(stack, level{indent, child, key})
			continue
		}
		if parent.name == "bus" {
			continue
		}
		// The numeric cell is right-aligned. Some class descriptors
		// reserve twelve additional columns for their field labels.
		width := 25
		switch parent.name {
		case "videocontrol_interface_descriptor", "videostreaming_interface_descriptor", "cdc_mbim_extended":
			width = 37
		}
		// Walk back to separators so long numeric fields remain intact.
		cut := func(end int) int {
			end = min(len(s), end)
			for end > 0 && end < len(s) && s[end] != ' ' {
				end--
			}
			return end
		}
		right := cut(width)
		left := len(s)
		if len(s) > width-4 {
			left = cut(max(0, min(width-4, right-1)))
		}
		key := strings.TrimSpace(s[:left])
		field := object{}
		if left == 0 {
			key = s[:min(len(s), width-7)]
		} else if val := strings.TrimSpace(s[left:right]); val != "" {
			field["value"] = val
		}
		if desc := strings.TrimSpace(s[right:]); desc != "" {
			field["description"] = desc
		}
		if strings.HasPrefix(s, "bPwrOn2PwrGood ") {
			f := strings.Fields(s)
			if len(f) >= 4 && f[2] == "*" {
				key = f[0]
				field["value"] = f[1] + " *"
				field["description"] = strings.Join(f[3:], " ")
			}
		}
		r[key] = field
		stack = append(stack, level{indent, field, "field"})
	}
	return rows, nil
}
