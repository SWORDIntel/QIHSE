/* SPDX-License-Identifier: LicenseRef-SRSL-1.1 */
#ifndef QIHSE_CODEGRAPH_ZSTD_H
#define QIHSE_CODEGRAPH_ZSTD_H
/* Shared by every persisted CodeGraph writer. This affects encode cost and
 * ratio only; readers accept every level. Override at build time when
 * measurements on a different workload justify another Zstd setting. */
#ifndef CG_CODEGRAPH_ZSTD_LEVEL
#define CG_CODEGRAPH_ZSTD_LEVEL 6
#endif
#endif
