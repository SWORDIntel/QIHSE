/* SPDX-License-Identifier: LicenseRef-SRSL-1.1 */
#ifndef QIHSE_CODEGRAPH_STREAM_H
#define QIHSE_CODEGRAPH_STREAM_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

typedef struct cg_stream_reader cg_stream_reader;

/* Stream a CodeGraph JSONL export from a regular FILE*. Auto-detects a
 * Zstandard frame and then a tar archive. In tar mode only the regular member
 * graph.qihse.jsonl is exposed; other regular/directory/metadata members are
 * skipped, while duplicate targets, links/devices, malformed archives and
 * streams exceeding max_decompressed fail closed. */
cg_stream_reader *cg_stream_open(FILE *source, uint64_t max_decompressed, size_t max_line);
bool cg_stream_encoded(const cg_stream_reader *reader);
/* Returns line length (>0, including the newline), 0 at EOF, -1 on read/decode
 * failure and -2 when a line exceeds max_line or lacks a terminating newline. */
ssize_t cg_stream_getline(cg_stream_reader *reader, char **line, size_t *capacity);
void cg_stream_close(cg_stream_reader *reader);
#endif
