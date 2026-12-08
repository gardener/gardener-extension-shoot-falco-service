// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package values

import (
	"testing"

	"k8s.io/utils/ptr"

	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/constants"
)

func TestSeedGardenPriorityClassName(t *testing.T) {
	tests := []struct {
		name       string
		configured *string
		want       string
	}{
		{"nil falls back to default", nil, constants.DefaultSeedGardenPriorityClassName},
		{"empty falls back to default", ptr.To(""), constants.DefaultSeedGardenPriorityClassName},
		{"configured value is used", ptr.To("custom-priority"), "custom-priority"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := seedGardenPriorityClassName(tt.configured); got != tt.want {
				t.Errorf("seedGardenPriorityClassName(%v) = %q, want %q", tt.configured, got, tt.want)
			}
		})
	}
}
