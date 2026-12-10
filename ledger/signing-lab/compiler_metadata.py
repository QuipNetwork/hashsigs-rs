"""Record compiler settings and ELF sections; no runtime memory claim."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from elftools.elf.elffile import ELFFile

root = Path(sys.argv[1])
result = dict(rustc=subprocess.check_output(["rustc", "-Vv"], text=True),
              lto=True, target="apex_p", features=["sdk-heap", "emulator-signing"],
              wallet_c_shim_opt="-Oz", builds={})
for opt in ["z", "2"]:
    path = root/opt/"app.elf"
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        sections = [{"name":s.name, "bytes":s["sh_size"], "flags":s["sh_flags"], "type":s["sh_type"]}
                    for s in elf.iter_sections() if s["sh_size"]]
    result["builds"][opt] = dict(opt_level=opt, sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        elf_file_bytes=path.stat().st_size, executable_section_bytes=sum(s["bytes"] for s in sections if s["flags"] & 4),
        sections=sections, build_log_sha256=hashlib.sha256((root/opt/"build.log").read_bytes()).hexdigest())
(root/"builds.json").write_text(json.dumps(result, indent=2)+"\n")
