// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package mutator

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestFalcoExtensionMutator(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Falco mutating admission test suite")
}

func boolValue(value bool) *bool {
	return &value
}
