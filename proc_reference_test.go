package jc_test

import (
	"encoding/json"
	jc "github.com/marcuoli/go-jc"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

// The proc tests use extensionless captures outside the .out/.json corpus.
func TestProcReference(t *testing.T) {
	py, z := os.Getenv("JC_REFERENCE_PYTHON"), os.Getenv("JC_REFERENCE_ZIP")
	if py == "" || z == "" {
		t.Skip("requires pinned reference")
	}
	const script = `import ast,zipfile,re,sys,jc,json
assert jc.__version__=='1.27.0'
z=zipfile.ZipFile(sys.argv[1])
base='jc-1.27.0/tests/'
data={}
for p in z.namelist():
 if not p.startswith(base+'test_proc_') or not p.endswith('.py'): continue
 name=p[len(base+'test_'):-3]
 for k in set(re.findall(r"fixtures/linux-proc/([a-z0-9_]+)['\"]",z.read(p).decode())):
  s=z.read(base+'fixtures/linux-proc/'+k).decode()
  data[k]=[name,s]
data['cmdline']=['proc_cmdline','BOOT_IMAGE=/vmlinuz ro quiet root=/dev/test']
assert len({n for n,s in data.values()})==53
for n in sorted({n for n,s in data.values()}):
 data['empty_'+n]=[n,'']
tree=ast.parse(z.read(base+'test_proc_cmdline.py'))
for i,node in enumerate(ast.walk(tree)):
 if isinstance(node,ast.Assign) and node.targets[0].id in ('test_map','data'):
  values=ast.literal_eval(node.value)
  for j,s in enumerate(values if isinstance(values,dict) else [values]):
   data[f'inline_{i}_{j}']=['proc_cmdline',s]
for k,(name,s) in data.items():
 for parser in ([name] if k.startswith(('empty_','inline_')) else [name,'proc']):
  try: w=[jc.parse(parser,s,quiet=True,raw=r) for r in [False,True]]
  except jc.exceptions.ParseError:
   if parser!='proc': raise
   continue
  print(json.dumps(dict(Name=parser,Key=k,Input=s,Want=w)))`
	cmd := exec.CommandContext(t.Context(), py, "-B", "-c", script, z)
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	count := 0
	for dec.More() {
		var x struct {
			Name, Key, Input string
			Want             []json.RawMessage
		}
		if err := dec.Decode(&x); err != nil {
			t.Fatal(err)
		}
		count++
		for mode, w := range x.Want {
			name := strings.ReplaceAll(x.Name, "_", "-")
			t.Run(name+"/"+x.Key+"/"+[]string{"normal", "raw"}[mode], func(t *testing.T) {
				r, err := jc.Parse(name, []byte(x.Input), jc.WithRaw(mode == 1))
				if err != nil {
					t.Fatal(err)
				}
				got, err := json.Marshal(r.Data)
				if err != nil {
					t.Fatal(err)
				}
				a, b := decode(t, got), decode(t, w)
				if !reflect.DeepEqual(a, b) {
					t.Errorf("%.200s", difference(a, b))
				}
			})
		}
	}
	t.Log("proc captures", count)
	if count != 221 {
		t.Error("missing proc inputs")
	}
}
