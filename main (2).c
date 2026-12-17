#copied from compiler
#Instructions developed with help from ChatGPT OpenAI


import ast
import re
import struct
import sys

TEXT_START = 0x00400000
DATA_START = 0x10010000

MAGIC = b"MHC1"

REGISTERS = {
    "$zero": 0, "$0": 0, "$at": 1,
    "$v0": 2, "$v1": 3,
    "$a0": 4, "$a1": 5, "$a2": 6, "$a3": 7,
    "$t0": 8, "$t1": 9, "$t2": 10, "$t3": 11,
    "$t4": 12, "$t5": 13, "$t6": 14, "$t7": 15,
    "$s0": 16, "$s1": 17, "$s2": 18, "$s3": 19,
    "$s4": 20, "$s5": 21, "$s6": 22, "$s7": 23,
    "$t8": 24, "$t9": 25,
    "$k0": 26, "$k1": 27,
    "$gp": 28, "$sp": 29, "$fp": 30, "$ra": 31
}


def clean_line(line):
    """Remove comments and surrounding whitespace."""
    line = re.sub(r"#.*$", "", line)
    return line.strip()


def parse_register(name):
    name = name.strip().lower()

    if name not in REGISTERS:
        raise ValueError("Unknown register: " + name)

    return REGISTERS[name]


def parse_number(value):
    return int(value.strip(), 0)


def split_arguments(value):
    return [x.strip() for x in value.split(",")]


def read_source(filename):
    with open(filename, "r", encoding="utf-8") as file:
        return [clean_line(line) for line in file if clean_line(line)]


def parse_source(lines):
    """
    Separate source into data and text sections.
    Labels are retained with their associated statements.
    """
    section = None
    data_items = []
    text_items = []

    for original in lines:
        line = original.strip()

        if line == ".data":
            section = "data"
            continue

        if line == ".text":
            section = "text"
            continue

        label = None

        if ":" in line:
            label, line = line.split(":", 1)
            label = label.strip()
            line = line.strip()

        if section == "data":
            if line:
                data_items.append((label, line))
            elif label:
                data_items.append((label, None))

        elif section == "text":
            if label:
                text_items.append((label, None))
            if line:
                text_items.append((None, line))

        else:
            raise ValueError("Statement outside .data or .text: " + original)

    return data_items, text_items


def assemble_data(data_items):
    """Build data bytes and assign addresses to data labels."""
    data = bytearray()
    labels = {}
    address = DATA_START

    for label, statement in data_items:
        if label:
            if label in labels:
                raise ValueError("Duplicate label: " + label)
            labels[label] = address

        if statement is None:
            continue

        if statement.startswith(".asciiz"):
            match = re.fullmatch(r'\.asciiz\s+("(?:\\.|[^"\\])*")', statement)

            if not match:
                raise ValueError("Invalid .asciiz directive: " + statement)

            value = ast.literal_eval(match.group(1))
            encoded = value.encode("utf-8") + b"\x00"

            data.extend(encoded)
            address += len(encoded)

        elif statement.startswith(".byte"):
            values = split_arguments(statement[len(".byte"):].strip())

            for value in values:
                number = parse_number(value)

                if not -128 <= number <= 255:
                    raise ValueError(".byte value out of range: " + value)

                data.append(number & 0xFF)
                address += 1

        elif statement.startswith(".word"):
            values = split_arguments(statement[len(".word"):].strip())

            for value in values:
                number = parse_number(value)
                data.extend(struct.pack("<I", number & 0xFFFFFFFF))
                address += 4

        else:
            raise ValueError("Unsupported data directive: " + statement)

    return bytes(data), labels


def instruction_size(statement):
    """
    Determine how many machine instructions a source
    statement produces.
    """
    operation = statement.split()[0].lower()

    if operation == "la":
        return 8

    if operation in ("li", "move"):
        return 4

    return 4


def first_pass(text_items, data_labels):
    """Assign text addresses and calculate label addresses."""
    labels = dict(data_labels)
    pc = TEXT_START

    for label, statement in text_items:
        if label:
            if label in labels:
                raise ValueError("Duplicate label: " + label)
            labels[label] = pc

        if statement:
            pc += instruction_size(statement)

    return labels


def encode_r(rs, rt, rd, shamt, funct):
    return (
        (rs << 21)
        | (rt << 16)
        | (rd << 11)
        | (shamt << 6)
        | funct
    )


def encode_i(opcode, rs, rt, immediate):
    if not -32768 <= immediate <= 65535:
        raise ValueError("Immediate outside 16-bit range: " + str(immediate))

    return (
        (opcode << 26)
        | (rs << 21)
        | (rt << 16)
        | (immediate & 0xFFFF)
    )


def encode_instruction(statement, pc, labels):
    """Translate one assembly statement into machine words."""
    parts = statement.split(None, 1)
    operation = parts[0].lower()
    args = split_arguments(parts[1]) if len(parts) > 1 else []

    if operation == "li":
        if len(args) != 2:
            raise ValueError("li requires two arguments")

        rt = parse_register(args[0])
        value = parse_number(args[1])

        if not -32768 <= value <= 32767:
            raise ValueError("This assembler supports 16-bit li values only")

        return [encode_i(8, 0, rt, value)]

    if operation == "move":
        rd = parse_register(args[0])
        rs = parse_register(args[1])
        return [encode_r(rs, 0, rd, 0, 33)]

    if operation == "la":
        rt = parse_register(args[0])
        label = args[1]

        if label not in labels:
            raise ValueError("Unknown label: " + label)

        address = labels[label]
        upper = (address >> 16) & 0xFFFF
        lower = address & 0xFFFF

        return [
            encode_i(15, 0, rt, upper),
            encode_i(13, rt, rt, lower)
        ]

    if operation == "addi":
        rt = parse_register(args[0])
        rs = parse_register(args[1])
        immediate = parse_number(args[2])
        return [encode_i(8, rs, rt, immediate)]

    if operation == "add":
        rd = parse_register(args[0])
        rs = parse_register(args[1])
        rt = parse_register(args[2])
        return [encode_r(rs, rt, rd, 0, 32)]

    if operation == "sub":
        rd = parse_register(args[0])
        rs = parse_register(args[1])
        rt = parse_register(args[2])
        return [encode_r(rs, rt, rd, 0, 34)]

    if operation == "div":
        rs = parse_register(args[0])
        rt = parse_register(args[1])
        return [encode_r(rs, rt, 0, 0, 26)]

    if operation == "mfhi":
        rd = parse_register(args[0])
        return [encode_r(0, 0, rd, 0, 16)]

    if operation == "beq":
        rs = parse_register(args[0])
        rt = parse_register(args[1])
        target = args[2]

        if target not in labels:
            raise ValueError("Unknown branch label: " + target)

        offset = (labels[target] - (pc + 4)) // 4
        return [encode_i(4, rs, rt, offset)]

    if operation == "j":
        target = args[0]

        if target not in labels:
            raise ValueError("Unknown jump label: " + target)

        address = labels[target]

        if ((pc + 4) >> 28) != (address >> 28):
            raise ValueError("Jump target is outside the current 256 MB region")

        return [(2 << 26) | ((address >> 2) & 0x03FFFFFF)]

    if operation == "syscall":
        return [12]

    raise ValueError("Unsupported instruction: " + statement)


def write_container(filename, code, data):
    """
    File format:
    4 bytes  - magic identifier MHC1
    4 bytes  - text start address
    4 bytes  - data start address
    4 bytes  - code size in bytes
    4 bytes  - data size in bytes
    N bytes  - machine code
    N bytes  - data
    """
    header = (
        MAGIC
        + struct.pack("<IIII", TEXT_START, DATA_START, len(code), len(data))
    )

    return header + code + data


def assemble(filename):
    lines = read_source(filename)
    data_items, text_items = parse_source(lines)

    data, data_labels = assemble_data(data_items)
    labels = first_pass(text_items, data_labels)

    code = bytearray()
    pc = TEXT_START

    for label, statement in text_items:
        if statement is None:
            continue

        words = encode_instruction(statement, pc, labels)

        for word in words:
            # Store each 32-bit instruction in little-endian byte order.
            code.extend(struct.pack("<I", word))
            pc += 4

    container = write_container("fizzbuzz.mhc-bin", bytes(code), data)

    # ASCII file: each byte is written as eight binary characters.
    with open("fizzbuzz.mhc-ascii", "w", encoding="ascii") as file:
        for byte in container:
            file.write(format(byte, "08b") + "\n")

    # Binary file: raw bytes.
    with open("fizzbuzz.mhc-bin", "wb") as file:
        file.write(container)

    print("Assembly successful.")
    print("Text start: 0x%08X" % TEXT_START)
    print("Data start: 0x%08X" % DATA_START)
    print("Instructions: %d" % (len(code) // 4))
    print("Code bytes: %d" % len(code))
    print("Data bytes: %d" % len(data))
    print("Created fizzbuzz.mhc-ascii")
    print("Created fizzbuzz.mhc-bin")


if __name__ == "__main__":
    source = sys.argv[1] if len(sys.argv) > 1 else "fizzbuzz.asm"

    try:
        assemble(source)
    except (ValueError, KeyError, OSError, SyntaxError) as error:
        print("Assembler error:", error)
        sys.exit(1)
