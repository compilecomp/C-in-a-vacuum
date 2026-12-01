# strip_line

Function ID: CS-a43 (domain CS)

## Tier 1: Beginner

Takes one line and splits it into the code part and the comment part, with string-literal contents blanked out. The cursor advances by the true width of each UTF-8 character it reads, so multi-byte input can never split a character.

## Tier 2: Silicon Reality

One pass over the line's bytes: block-comment state carries across lines; the cursor advances by the encoded width of the decoded character (previously by the width of a byte mis-decoded as Latin-1, which could land mid-character and panic the scanner on legal UTF-8 such as em-dashes in doc content; fixed with regression evidence, ticket CEP-122). ASCII delimiters (//, /*, */, \", \\) match only at character boundaries because UTF-8 continuation bytes never collide with ASCII. O(bytes) per line, deterministic.

## Silent Failure Checklist

1. Fallbacks: none; a line is always split into code and comment parts.
2. Truncation: none; the full byte sequence is consumed.
3. Wrapping: none; cursor arithmetic is addition on byte indices bounded by the slice length.
4. Error codes: none for well-formed UTF-8 input; bootstrap diagnostics upstream.
