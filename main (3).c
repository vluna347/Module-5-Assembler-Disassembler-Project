#copied from compiler
#Instructions developed with help from ChatGPT OpenAI


import json
import struct
import sys

MAGIC = b"MHC1"

REGISTERS = [
    "$zero", "$at", "$v0", "$v1",
    "$a0", "$a1", "$a2", "$a3",
    "$t0", "$t1", "$t2", "$t3",
    "$t4", "$t5", "$t6", "$t7",
    "$s0", "$s1", "$s2", "$s3",
    "$s4", "$s5", "$s6", "$s7",
    "$t8", "$t9", "$k0", "$k1",
    "$gp", "$sp", "$fp", "$ra"
]


def read_ascii(filename):
    """Reads the ASCII 0/1 representation and convert it to bytes."""
    result = bytearray()

    with open(filename, "r", encoding="ascii") as file:
        for line_number, line in enumerate(file, 1):
            bits = line.strip()

            if not bits:
                continue

            if len(bits) != 8 or any(bit not in "01" for bit in bits):
                raise ValueError(
                    "Invalid binary text on line " + str(line_number)
                )

            result.append(int(bits, 2))

    return bytes(result)


def read_binary(filename):
    """Reads the raw binary machine-code file."""
    with open(filename, "rb") as file:
        return file.read()


def parse_container(content):
    """Checks the header and separate code and data."""
    if len(content) < 20:
        raise ValueError("File is too small to contain an MHC header")

    if content[:4] != MAGIC:
        raise ValueError("Invalid file: MHC1 header not found")

    text_start, data_start, code_size, data_size = struct.unpack(
        "<IIII", content[4:20]
    )

    expected_size = 20 + code_size + data_size

    if len(content) != expected_size:
        raise ValueError("File size does not match header information")

    if code_size % 4 != 0:
        raise ValueError("Code section size must be divisible by four")

    code = content[20:20 + code_size]
    data = content[20 + code_size:expected_size]

    return text_start, data_start, code, data


def signed16(value):
    """Converts a 16-bit value to a signed integer."""
    return value - 65536 if value & 0x8000 else value


def get_data_strings(data, data_start):
    """
    Reconstructs null-terminated strings from the data section.
    Each string receives a generated label.
    """
    strings = []
    labels = {}
    position = 0

    while position < len(data):
        end = data.find(b"\x00", position)

        if end == -1:
            # Remaining bytes are not a null-terminated string.
            remaining = data[position:]
            if remaining:
                strings.append((data_start + position, remaining, False))
            break

        value = data[position:end]
        address = data_start + position

        strings.append((address, value, True))
        position = end + 1

    output = []

    for address, value, is_string in strings:
        label = "data_%08X" % address
        labels[address] = label

        if is_string:
            try:
                decoded = value.decode("utf-8")
                output.append((label, ".asciiz " + json.dumps(decoded)))
            except UnicodeDecodeError:
                output.append((
                    label,
                    ".byte " + ", ".join(str(byte) for byte in value)
                ))
        else:
            output.append((
                label,
                ".byte " + ", ".join(str(byte) for byte in value)
            ))

    return output, labels


def decode_word(word, pc, data_start, data_end):
    """Decodes one MIPS machine instruction."""
    opcode = (word >> 26) & 0x3F
    rs = (word >> 21) & 0x1F
    rt = (word >> 16) & 0x1F
    rd = (word >> 11) & 0x1F
    shamt = (word >> 6) & 0x1F
    funct = word & 0x3F
    immediate = word & 0xFFFF

    if opcode == 0:
        if funct == 32:
            return ("add", rs, rt, rd)

        if funct == 34:
            return ("sub", rs, rt, rd)

        if funct == 33:
            if rt == 0:
                return ("move", rs, rd)
            if rs == 0:
                return ("move", rt, rd)
            return ("addu", rs, rt, rd)

        if funct == 26:
            return ("div", rs, rt)

        if funct == 16:
            return ("mfhi", rd)

        if funct == 12:
            return ("syscall",)

    if opcode == 8:
        value = signed16(immediate)

        if rs == 0:
            return ("li", rt, value)

        return ("addi", rt, rs, value)

    if opcode == 15:
        return ("lui", rt, immediate)

    if opcode == 13:
        return ("ori", rt, rs, immediate)

    if opcode == 4:
        offset = signed16(immediate)
        target = pc + 4 + (offset * 4)
        return ("beq", rs, rt, target)

    if opcode == 2:
        address = ((pc + 4) & 0xF0000000) | (
            (word & 0x03FFFFFF) << 2
        )
        return ("j", address)

    raise ValueError("Unknown instruction 0x%08X at 0x%08X" % (word, pc))


def disassemble_code(code, text_start, data_start, data_end):
    """Decodes code and identify branch and jump destinations."""
    instructions = []
    branch_targets = set()

    for offset in range(0, len(code), 4):
        pc = text_start + offset
        word = struct.unpack("<I", code[offset:offset + 4])[0]

        instruction = decode_word(word, pc, data_start, data_end)
        instructions.append((pc, instruction))

        if instruction[0] == "beq":
            branch_targets.add(instruction[3])

        elif instruction[0] == "j":
            branch_targets.add(instruction[1])

    return instructions, branch_targets


def instruction_to_text(instruction, pc, code_labels, data_labels):
    """Converts a decoded instruction into readable MIPS assembly."""
    op = instruction[0]

    if op == "add":
        _, rs, rt, rd = instruction
        return "add %s, %s, %s" % (
            REGISTERS[rd], REGISTERS[rs], REGISTERS[rt]
        )

    if op == "sub":
        _, rs, rt, rd = instruction
        return "sub %s, %s, %s" % (
            REGISTERS[rd], REGISTERS[rs], REGISTERS[rt]
        )

    if op == "move":
        _, rs, rd = instruction
        return "move %s, %s" % (REGISTERS[rd], REGISTERS[rs])

    if op == "addu":
        _, rs, rt, rd = instruction
        return "addu %s, %s, %s" % (
            REGISTERS[rd], REGISTERS[rs], REGISTERS[rt]
        )

    if op == "div":
        _, rs, rt = instruction
        return "div %s, %s" % (REGISTERS[rs], REGISTERS[rt])

    if op == "mfhi":
        return "mfhi " + REGISTERS[instruction[1]]

    if op == "syscall":
        return "syscall"

    if op == "li":
        _, rt, value = instruction
        return "li %s, %d" % (REGISTERS[rt], value)

    if op == "addi":
        _, rt, rs, value = instruction
        return "addi %s, %s, %d" % (
            REGISTERS[rt], REGISTERS[rs], value
        )

    if op == "lui":
        _, rt, immediate = instruction
        return "lui %s, %d" % (REGISTERS[rt], immediate)

    if op == "ori":
        _, rt, rs, immediate = instruction
        return "ori %s, %s, %d" % (
            REGISTERS[rt], REGISTERS[rs], immediate
        )

    if op == "beq":
        _, rs, rt, target = instruction
        label = code_labels.get(target, "0x%08X" % target)
        return "beq %s, %s, %s" % (
            REGISTERS[rs], REGISTERS[rt], label
        )

    if op == "j":
        target = instruction[1]
        label = code_labels.get(target, "0x%08X" % target)
        return "j " + label

    raise ValueError("Cannot reconstruct instruction: " + op)


def reconstruct(instructions, branch_targets, data, data_start):
    """Generate a new assembly file."""
    data_end = data_start + len(data)

    data_lines, data_labels = get_data_strings(data, data_start)

    # Create labels for branch and jump destinations.
    code_labels = {}

    instruction_addresses = {pc for pc, _ in instructions}

    for address in sorted(branch_targets):
        if address in instruction_addresses:
            code_labels[address] = "L_%08X" % address

    output = []

    if data_lines:
        output.append(".data")

        for label, statement in data_lines:
            output.append(label + ": " + statement)

    output.append("")
    output.append(".text")

    index = 0

    while index < len(instructions):
        pc, instruction = instructions[index]
        operation = instruction[0]

        if pc in code_labels:
            output.append(code_labels[pc] + ":")

        # Recognize the two-instruction expansion of la.
        if operation == "lui" and index + 1 < len(instructions):
            next_pc, next_instruction = instructions[index + 1]

            if (
                next_pc == pc + 4
                and next_instruction[0] == "ori"
                and next_instruction[1] == instruction[1]
                and next_instruction[2] == instruction[1]
            ):
                address = (
                    (instruction[2] << 16)
                    | next_instruction[3]
                )

                if data_start <= address < data_end:
                    label = data_labels.get(address)

                    if label is None:
                        label = "data_%08X" % address

                    output.append(
                        "la %s, %s" % (REGISTERS[instruction[1]], label)
                    )
                    index += 2
                    continue

        output.append(
            instruction_to_text(
                instruction, pc, code_labels, data_labels
            )
        )

        index += 1

    return "\n".join(output) + "\n"


def disassemble(filename, file_type):
    if file_type == "ascii":
        content = read_ascii(filename)

    elif file_type == "binary":
        content = read_binary(filename)

    else:
        raise ValueError("Choose ascii or binary as the file type")

    text_start, data_start, code, data = parse_container(content)

    instructions, branch_targets = disassemble_code(
        code,
        text_start,
        data_start,
        data_start + len(data)
    )

    assembly = reconstruct(
        instructions,
        branch_targets,
        data,
        data_start
    )

    with open(
        "fizzbuzz-reconstructed.asm",
        "w",
        encoding="utf-8"
    ) as file:
        file.write(assembly)

    print("Disassembly successful.")
    print("Instructions decoded:", len(instructions))
    print("Data bytes reconstructed:", len(data))
    print("Created fizzbuzz-reconstructed.asm")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage:")
        print("python disassembler.py filename ascii")
        print("python disassembler.py filename binary")
        sys.exit(1)

    try:
        disassemble(sys.argv[1], sys.argv[2].lower())

    except (ValueError, OSError, struct.error) as error:
        print("Disassembler error:", error)
        sys.exit(1)
