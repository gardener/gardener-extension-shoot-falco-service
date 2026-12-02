// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"context"
	"testing"

	gardencorev1beta1 "github.com/gardener/gardener/pkg/apis/core/v1beta1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"sigs.k8s.io/controller-runtime/pkg/client"
	crfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/constants"
)

const refTestNamespace = "garden"

func newRefTestClient(objs ...client.Object) client.Client {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = autoscalingv1.AddToScheme(scheme)
	return crfake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
}

func secretRef(name string) gardencorev1beta1.NamedResourceReference {
	return gardencorev1beta1.NamedResourceReference{
		Name:        name,
		ResourceRef: autoscalingv1.CrossVersionObjectReference{APIVersion: "v1", Kind: "Secret", Name: name},
	}
}

func TestReconcileGardenRefSecrets_OnlyReferencedAreProjected(t *testing.T) {
	// Two source secrets exist in the Garden resource set, but only one is referenced by Falco.
	c := newRefTestClient(
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: refTestNamespace, Name: "used"}, Data: map[string][]byte{"k": []byte("v")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: refTestNamespace, Name: "unused"}, Data: map[string][]byte{"k": []byte("v")}},
	)
	resources := []gardencorev1beta1.NamedResourceReference{secretRef("used"), secretRef("unused")}
	referenced := sets.New[string]("used")

	if err := reconcileGardenRefSecrets(context.Background(), c, refTestNamespace, resources, referenced); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// ref-used must exist and carry the ownership label.
	got := &corev1.Secret{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: refTestNamespace, Name: "ref-used"}, got); err != nil {
		t.Fatalf("expected ref-used to be projected: %v", err)
	}
	if got.Labels[constants.GardenRefResourceLabel] != "true" {
		t.Errorf("ref-used is missing the ownership label, got labels=%v", got.Labels)
	}

	// ref-unused must NOT exist.
	err := c.Get(context.Background(), types.NamespacedName{Namespace: refTestNamespace, Name: "ref-unused"}, &corev1.Secret{})
	if !apierrors.IsNotFound(err) {
		t.Errorf("expected ref-unused to be absent, got err=%v", err)
	}
}

func TestReconcileGardenRefSecrets_PrunesOrphansButNotForeignObjects(t *testing.T) {
	c := newRefTestClient(
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: refTestNamespace, Name: "used"}, Data: map[string][]byte{"k": []byte("v")}},
		// A previously-projected ref secret this extension owns, now orphaned (no longer referenced).
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace: refTestNamespace, Name: "ref-stale",
			Labels: map[string]string{constants.GardenRefResourceLabel: "true"},
		}},
		// A foreign ref-* secret the extension does NOT own (no label) must never be deleted.
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: refTestNamespace, Name: "ref-foreign"}},
	)
	resources := []gardencorev1beta1.NamedResourceReference{secretRef("used")}
	referenced := sets.New[string]("used")

	if err := reconcileGardenRefSecrets(context.Background(), c, refTestNamespace, resources, referenced); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Orphaned, extension-owned ref-stale must be pruned.
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: refTestNamespace, Name: "ref-stale"}, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Errorf("expected orphaned ref-stale to be pruned, got err=%v", err)
	}
	// Foreign ref-foreign (unlabelled) must be left untouched.
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: refTestNamespace, Name: "ref-foreign"}, &corev1.Secret{}); err != nil {
		t.Errorf("foreign ref-foreign must not be deleted, got err=%v", err)
	}
	// Currently-referenced ref-used must exist.
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: refTestNamespace, Name: "ref-used"}, &corev1.Secret{}); err != nil {
		t.Errorf("expected ref-used to exist, got err=%v", err)
	}
}

func TestReconcileGardenRefSecrets_UpdatesExistingProjection(t *testing.T) {
	c := newRefTestClient(
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: refTestNamespace, Name: "used"}, Data: map[string][]byte{"k": []byte("new")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace: refTestNamespace, Name: "ref-used",
			Labels: map[string]string{constants.GardenRefResourceLabel: "true"},
		}, Data: map[string][]byte{"k": []byte("old")}},
	)
	resources := []gardencorev1beta1.NamedResourceReference{secretRef("used")}
	referenced := sets.New[string]("used")

	if err := reconcileGardenRefSecrets(context.Background(), c, refTestNamespace, resources, referenced); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	got := &corev1.Secret{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: refTestNamespace, Name: "ref-used"}, got); err != nil {
		t.Fatalf("expected ref-used: %v", err)
	}
	if string(got.Data["k"]) != "new" {
		t.Errorf("expected ref-used data to be updated to 'new', got %q", string(got.Data["k"]))
	}
}

func TestFalcoReferencedResourceNames(t *testing.T) {
	if got := falcoReferencedResourceNames(nil); got.Len() != 0 {
		t.Errorf("expected empty set for nil config, got %v", got)
	}
}
