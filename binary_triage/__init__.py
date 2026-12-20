"""binary-triage: fast static triage for ELF/PE/unknown binaries."""
from .triage import (detect_magic, entropy, extract_strings, find_indicators,
                     parse_elf, parse_pe, render_markdown, triage_file)

__version__ = "1.0.0"
__all__ = ["detect_magic", "entropy", "extract_strings", "find_indicators",
           "parse_elf", "parse_pe", "render_markdown", "triage_file", "__version__"]
