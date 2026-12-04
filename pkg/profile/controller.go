// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"context"
	"fmt"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/apis/profile/v1alpha1"
)

// ControllerName is the name of the FalcoProfile controller.
const ControllerName = "falcoprofile"

// Reconciler keeps a FalcoProfileManager's version/image maps in sync with the FalcoProfile
// custom resources in the source cluster. It replaces the previous self-managed watch: the
// controller-runtime manager owns the informer and its client, so the token is refreshed and the
// watch reconnects automatically (the old watch failed with "Unauthorized" on non-leader replicas).
type Reconciler struct {
	client  client.Client
	manager *FalcoProfileManager
	logger  logr.Logger
}

// Reconcile re-lists all FalcoProfiles and rebuilds the manager's maps. The request is ignored:
// any add/update/delete of any FalcoProfile triggers a full rebuild from the (cached) list.
func (r *Reconciler) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	list := &v1alpha1.FalcoProfileList{}
	if err := r.client.List(ctx, list); err != nil {
		return reconcile.Result{}, fmt.Errorf("failed to list FalcoProfiles: %w", err)
	}
	profiles := make([]*v1alpha1.FalcoProfile, 0, len(list.Items))
	for i := range list.Items {
		profiles = append(profiles, &list.Items[i])
	}
	r.manager.Rebuild(profiles)
	return reconcile.Result{}, nil
}

// AddToManager registers the FalcoProfile controller with mgr, watching FalcoProfiles in
// srcCluster (for the extension this is the garden cluster; for admission it is the manager's own
// cluster). When leaderElectionIndependent is true the controller runs on every replica rather than
// only the leader — admission needs this because its webhooks read the profile on all replicas,
// whereas the extension only needs it on the leader (the only replica that reconciles).
func AddToManager(mgr manager.Manager, srcCluster cluster.Cluster, fpm *FalcoProfileManager, leaderElectionIndependent bool) error {
	r := &Reconciler{
		client:  srcCluster.GetClient(),
		manager: fpm,
		logger:  log.Log.WithName(ControllerName),
	}

	opts := controller.Options{}
	if leaderElectionIndependent {
		opts.NeedLeaderElection = ptr.To(false)
	}

	// Any change to any FalcoProfile enqueues a single fixed request that triggers a full rebuild.
	enqueue := handler.TypedEnqueueRequestsFromMapFunc(func(context.Context, *v1alpha1.FalcoProfile) []reconcile.Request {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: "falcoprofiles"}}}
	})

	return builder.ControllerManagedBy(mgr).
		Named(ControllerName).
		WatchesRawSource(source.Kind(srcCluster.GetCache(), &v1alpha1.FalcoProfile{}, enqueue)).
		WithOptions(opts).
		Complete(r)
}
