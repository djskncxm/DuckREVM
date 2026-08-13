from typing import Any
from archinfo import ArchPcode
from angr import load_shellcode
from angr.engines import UberEnginePcode
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN

DEFAULT_LANG_ID = "AARCH64:LE:64:v8A"


class Interpreter:
    def __init__(self):
        self.ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)

    def _getAsm(self, handler: list[dict[str, Any]]) -> list[str]:
        return [item["asm"] for item in handler]

    def _getMachineCode(self, ASM: list[str], base_addr: int = 0x1000) -> bytes:
        """将汇编指令列表汇编为机器码字节串"""
        machine_code = bytearray()
        for asm_line in ASM:
            encoding, count = self.ks.asm(asm_line, addr=base_addr + len(machine_code))
            if count == 0:
                raise ValueError(f"汇编失败: {asm_line}")
            machine_code.extend(encoding)
        return bytes(machine_code)

    def a(self, handler: list[dict[str, Any]], base_addr: int = 0x1000):
        """汇编并加载到 angr P-code 引擎中，返回 (project, state) 供后续分析"""
        asm_list = self._getAsm(handler)
        machine_code = self._getMachineCode(asm_list, base_addr)

        # 使用 load_shellcode 直接加载机器码，指定 P-code 引擎
        proj = load_shellcode(
            machine_code,  # 机器码字节串
            arch=ArchPcode(language=DEFAULT_LANG_ID),
            load_address=base_addr,
            engine=UberEnginePcode,  # 关键：指定 P-code 引擎
        )

        # 创建一个初始状态（程序入口）
        state = proj.factory.entry_state()
        return proj, state
