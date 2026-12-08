// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package profile

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

type FalcoProfile struct {
	metav1.TypeMeta
	metav1.ObjectMeta
	Spec Spec
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

type FalcoProfileList struct {
	metav1.TypeMeta
	metav1.ListMeta

	Items []FalcoProfile `json:"items"`
}

type Spec struct {
	Versions Versions
	Images   Images
}

type Versions struct {
	Falco         []FalcoVersion
	Falcosidekick []FalcosidekickVersion
	Falcoctl      []FalcoctlVersion
	Talon         []TalonVersion
}

type Images struct {
	Falco         []ImageSpec
	Falcosidekick []ImageSpec
	Falcoctl      []ImageSpec
	Talon         []ImageSpec
}

type FalcoVersion struct {
	Classification string
	ExpirationDate *string
	Version        string
	RulesVersion   string
}

type FalcosidekickVersion struct {
	Classification string
	ExpirationDate *string
	Version        string
}

type FalcoctlVersion struct {
	Classification string
	ExpirationDate *string
	Version        string
}

type TalonVersion struct {
	Classification string
	ExpirationDate *string
	Version        string
}

type ImageSpec struct {
	Version    string
	Repository string
	Tag        string
}

type Version interface {
	GetClassification() string
	GetExpirationDate() *string
	GetVersion() string
}

func (v FalcoVersion) GetVersion() string {
	return v.Version
}

func (v FalcoVersion) GetClassification() string {
	return v.Classification
}

func (v FalcoVersion) GetExpirationDate() *string {
	return v.ExpirationDate
}

func (v FalcosidekickVersion) GetVersion() string {
	return v.Version
}

func (v FalcosidekickVersion) GetClassification() string {
	return v.Classification
}

func (v FalcosidekickVersion) GetExpirationDate() *string {
	return v.ExpirationDate
}

func (v FalcoctlVersion) GetVersion() string {
	return v.Version
}

func (v FalcoctlVersion) GetClassification() string {
	return v.Classification
}

func (v FalcoctlVersion) GetExpirationDate() *string {
	return v.ExpirationDate
}

func (v TalonVersion) GetVersion() string {
	return v.Version
}

func (v TalonVersion) GetClassification() string {
	return v.Classification
}

func (v TalonVersion) GetExpirationDate() *string {
	return v.ExpirationDate
}
