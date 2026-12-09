// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package validator

import (
	"context"

	"github.com/gardener/gardener/pkg/apis/core"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// warningHandler wraps an admission handler and appends warnings for deprecated event
// destinations to responses that were allowed by the wrapped handler. It never changes the
// allow/deny decision.
type warningHandler struct {
	inner     admission.Handler
	validator *shoot
}

func newWarningHandler(inner admission.Handler, validator *shoot) admission.Handler {
	return &warningHandler{
		inner:     inner,
		validator: validator,
	}
}

func (h *warningHandler) Handle(ctx context.Context, req admission.Request) admission.Response {
	resp := h.inner.Handle(ctx, req)

	// Only decorate accepted requests; a denial already carries its own message.
	if !resp.Allowed {
		return resp
	}

	obj := h.objectForKind(req.Kind.Kind)
	if obj == nil || len(req.Object.Raw) == 0 {
		return resp
	}
	// Reuse the validator's decoder (built from the manager scheme) to stay consistent with
	// how the wrapped handler decodes the request object.
	if _, _, err := h.validator.decoder.Decode(req.Object.Raw, nil, obj); err != nil {
		// Decoding issues are the concern of the actual validator, not of this decorator.
		return resp
	}

	if warnings := h.validator.DeprecatedDestinationWarnings(obj); len(warnings) > 0 {
		resp = resp.WithWarnings(warnings...)
	}
	return resp
}

// objectForKind returns an empty object of the type matching the admission request kind.
func (h *warningHandler) objectForKind(kind string) client.Object {
	switch kind {
	case "Shoot":
		return &core.Shoot{}
	case "Seed":
		return &core.Seed{}
	default:
		return nil
	}
}
