import json
from collections import deque


from .parse import TraceParser


class Matcher:
    def __init__(self, Parser: TraceParser, config: str) -> None:
        self.parser = Parser
        with open(config, "rt") as f:
            self.config = json.loads(f.read())
        self.window_size = 4
        self.instWindow = deque(maxlen=self.window_size)
        self.vm_stack = []
        self.current_vm_depth_ = 0
        self.funcStart = []
        self.funcEnd = []
        for i in self.config["handlers"]:
            self.funcStart.append(i["addr"])
            self.funcEnd.append(i["end_addr"])

    def match(self):
        for k, inst in enumerate(self.parser.iter_atomic_objects()):
            try:
                if inst is None:
                    raise ValueError("inst is None, expected non-null JSON object")
                self.instWindow.append(inst)

                if len(self.instWindow) < self.window_size:
                    continue

                _0 = self.instWindow[0]["asm"].lower().replace(" ", "")
                _1 = self.instWindow[1]["asm"].lower().replace(" ", "")
                _2 = self.instWindow[2]["asm"].lower().replace(" ", "")
                _3 = self.instWindow[3]["asm"].lower().replace(" ", "")

                if (
                    (_0.startswith("addx26"))
                    and (_1.startswith("add"))
                    and (_2.startswith("br") and "x" in _2)
                    and (_3.startswith("ldr") and "[x26" in _3)
                ):
                    br = self.instWindow[2]["off"]
                    ldr = self.instWindow[3]["off"]
                    print("br => ", br, " ldr => ", ldr)

            except ValueError as ve:
                print(k, ve)
                break
