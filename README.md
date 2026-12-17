Part 3- Assembler
The assembler reads a MIPS assembly source file and translates the instructions into a 32 bit MIPS machine instruction using two passes.

Pass 1:
- Readds the .data and .text sections
- Assigns addresses to labels
- Calculates instruction adresses

Pass 2:
- Encodes each instruction
- Resolves branch and jump destinations
- Writes machine code to output files

  Output formats:
  fizzbuzz.mhc-ascii
  Text file containing eight binary digits per byte. Each line represents one byte.

  fizzbuzz.mhc-bin:
  Binary file containing machine code and data bytes.

  Part 4- Disassembler
  The disassembler reads either ASCII or binary file.

  - Separates instructions from data.
  - Decodes supported MIPS instructions
  - Reconstructs null-terminated data strings
  - Reconstructs branch and jump labels
