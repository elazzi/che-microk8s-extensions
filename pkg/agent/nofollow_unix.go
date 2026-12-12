// SPDX-License-Identifier: EPL-2.0
//go:build !windows

package agent

import "syscall"

const oNoFollow = syscall.O_NOFOLLOW
