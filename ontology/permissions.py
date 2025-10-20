"""
Feature-based permission enforcement for Magellan API.
Checks JWT-provided feature flags or permission scopes embedded on the user object.
"""
from typing import Iterable, List

from rest_framework.permissions import BasePermission


class FeatureFlagPermission(BasePermission):
    """
    Verifies that the authenticated user possesses the feature flag(s) required by the view.
    Views can declare a `required_features` mapping keyed by action name, http verb, or 'any'.
    """

    message = "Missing required feature flag for this operation."

    def has_permission(self, request, view) -> bool:
        required = self._get_required_features(request, view)
        if not required:
            return True

        user_features = set(getattr(request.user, "features", []) or [])
        user_permissions = set()

        permissions_payload = getattr(request.user, "permissions", {}) or {}
        if isinstance(permissions_payload, dict):
            for scopes in permissions_payload.values():
                if isinstance(scopes, Iterable):
                    user_permissions.update(scopes)
        elif isinstance(permissions_payload, Iterable):
            user_permissions.update(permissions_payload)

        return self._evaluate_feature_set(required, user_features, user_permissions)

    def has_object_permission(self, request, view, obj) -> bool:
        return self.has_permission(request, view)

    @staticmethod
    def _evaluate_feature_set(required: List[str], features: set, permissions: set) -> bool:
        if not required:
            return True
        for feature in required:
            if feature in features or feature in permissions:
                continue
            return False
        return True

    @staticmethod
    def _get_required_features(request, view) -> List[str]:
        mapping = getattr(view, "required_features", None)
        if not mapping:
            return []

        # For viewsets prefer action (set by DRF router) before method
        action = getattr(view, "action", None)
        if action and isinstance(mapping, dict):
            features = mapping.get(action)
            if features is not None:
                return features

        method_key = request.method.lower()
        if isinstance(mapping, dict):
            for key in (method_key, request.method, "any"):
                features = mapping.get(key)
                if features is not None:
                    return features

        if isinstance(mapping, (list, tuple)):
            return list(mapping)

        return []
