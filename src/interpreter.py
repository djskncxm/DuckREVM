from typing import Any
from archinfo import arch_from_id
from angr import load_shellcode
from angr.block import Block
import pyvex


class Interpreter:
    def __init__(self) -> None:

        self.arch = arch_from_id("aarch64")
        self.proj = None
        self.state = None

        self.REG_X21 = self._off("x21")  # vreg 文件基址
        self.REG_X26 = self._off("x26")  # bytecode 指针 (vpc)
        self.REG_X25 = self._off("x25")  # handler 表基址 (dispatch, 不参与数据流)
        self.REG_SP = self._off("sp")  # vm 栈

    def _off(self, reg_name: str) -> int:
        """返回给定寄存器名称在该架构下的偏移量"""
        if reg_name not in self.arch.registers:
            # 可尝试别名补全，这里简化
            raise KeyError(f"未找到寄存器: {reg_name}")
        return self.arch.registers[reg_name][0]

    @staticmethod
    def _getAsm(handler: list[dict[str, Any]]) -> list[str]:
        return [item["asm"] for item in handler]

    def a(self, handler: list[dict[str, Any]]):
        """把 handler 汇编文本交给 load_shellcode 汇编并载入 angr VEX 引擎，返回 (project, state)"""
        # 传字符串会自动走 arch.asm()（keystone），多行指令地址自动递增，
        # 与逐条汇编字节一致（已验证），无需手动 _getMachineCode。
        asm_text = "\n".join(self._getAsm(handler))
        base_addr: int = int(handler[0]["off"], 16)
        print(hex(base_addr))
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

        block = proj.factory.block(base_addr)
        self.b(block)

        return proj, state

    def b(self, block: Block):
        irsb = block.vex
        for stmt in irsb.statements:
            if isinstance(stmt, pyvex.IRStmt.Put):
                pass
                # if isinstance(stmt.data, pyvex.IRExpr.Get):
                #     stmt.pp()
                #     print(
                #         stmt.tmp,
                #         " | ",
                #         stmt.data.tag,
                #         " | ",
                #         stmt.data.type,
                #         " | ",
                #         stmt.data.offset,
                #     )
                if isinstance(stmt.data, pyvex.IRExpr.RdTmp):
                    stmt.pp()
