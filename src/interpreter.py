from typing import Any
from archinfo import arch_from_id
from angr import load_shellcode


class Interpreter:
    @staticmethod
    def _getAsm(handler: list[dict[str, Any]]) -> list[str]:
        return [item["asm"] for item in handler]

    def a(self, handler: list[dict[str, Any]], base_addr: int = 0x1000):
        """把 handler 汇编文本交给 load_shellcode 汇编并载入 angr VEX 引擎，返回 (project, state)"""
        # 传字符串会自动走 arch.asm()（keystone），多行指令地址自动递增，
        # 与逐条汇编字节一致（已验证），无需手动 _getMachineCode。
        asm_text = "\n".join(self._getAsm(handler))
        proj = load_shellcode(
            asm_text,
            arch=arch_from_id("aarch64"),
            load_address=base_addr,
        )

        # 创建一个初始状态（程序入口）
        state = proj.factory.entry_state()
        # load_shellcode 的 entry_point 默认 start_offset=0，blob 实际映射在 base_addr，
        # 不手动对齐的话 step 会从 0x0 取指令报错。
        state.ip = base_addr
        return proj, state
