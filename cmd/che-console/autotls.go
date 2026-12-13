// SPDX-License-Identifier: EPL-2.0

package main

import "github.com/elazzi/che-microk8s-extensions/pkg/autotls"

func ensureSelfSignedTLSCert(dir string) (certPath, keyPath string, err error) {
	return autotls.EnsureSelfSignedCert(dir, "Eclipse Che Enterprise Console (Auto-TLS)")
}
