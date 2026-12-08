// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestFalcoExtensionLifecycle(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Falco lifecycle controller test suite")
}
