"""
DRF Authentication using JWKS (JSON Web Key Set)
- Validates RS256 JWTs locally without API calls to Aegis
- Fetches public keys from Aegis JWKS endpoint
- Caches JWKS for 5 minutes to avoid repeated fetches
- Standard OIDC pattern - no latency bottleneck
"""
import time
import jwt
from jwt import PyJWKClient
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed
from django.conf import settings
import logging

logger = logging.getLogger(__name__)


class AegisJWTAuthentication(BaseAuthentication):
    """
    DRF authentication class - validates JWT tokens from Aegis
    - Supports both RS256 (with JWKS) and HS256 (with shared secret)
    - Falls back to HS256 when JWKS is empty
    - Caches JWKS client for 5 minutes
    """
    _cache = {"jwks_client": None, "ts": 0}
    
    def _jwks(self):
        """Get JWKS client with 5-minute cache"""
        if not self._cache["jwks_client"] or time.time() - self._cache["ts"] > 300:
            jwks_url = f"{settings.AEGIS_API_URL}/api/v1/auth/.well-known/jwks.json"
            self._cache["jwks_client"] = PyJWKClient(jwks_url)
            self._cache["ts"] = time.time()
            logger.debug(f"JWKS client refreshed from {jwks_url}")
        return self._cache["jwks_client"]
    
    def _get_signing_key(self, token):
        """Get signing key, falling back to HS256 if JWKS is empty"""
        try:
            # Try to get key from JWKS first
            jwks_client = self._jwks()
            jwk_set = jwks_client.get_jwk_set()
            
            # If JWKS has keys, use RS256
            if jwk_set.keys:
                return jwks_client.get_signing_key_from_jwt(token).key, "RS256"
            else:
                # JWKS is empty, fall back to HS256 with shared secret
                logger.debug("JWKS empty, falling back to HS256")
                return getattr(settings, 'AEGIS_JWT_SECRET', 'change-me'), "HS256"
                
        except Exception as e:
            logger.debug(f"JWKS failed, falling back to HS256: {e}")
            return getattr(settings, 'AEGIS_JWT_SECRET', 'change-me'), "HS256"
    
    def authenticate(self, request):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return None
        
        token = auth_header[7:]  # Remove "Bearer "
        
        try:
            # Get signing key and algorithm
            signing_key, algorithm = self._get_signing_key(token)
            
            # Decode and validate JWT
            payload = jwt.decode(
                token,
                signing_key,
                algorithms=[algorithm],
                audience=getattr(settings, 'AEGIS_JWT_AUDIENCE', 'project-aegis-clients'),
                issuer=getattr(settings, 'AEGIS_JWT_ISSUER', 'project-aegis'),
                options={"verify_signature": True}
            )
            
            # Create user object with claims
            # For demo purposes, add required Magellan features
            demo_features = [
                'magellan.assets:read',
                'magellan.assets:write', 
                'magellan.risks:read',
                'magellan.risks:write',
                'magellan.findings:read',
                'magellan.findings:write',
                'magellan.recommendations:read',
                'magellan.recommendations:write',
                'ontology_read'
            ]
            
            user = AegisUser(
                id=payload.get("sub"),
                tenant_id=payload.get("tenant_id"),
                workspace_id=payload.get("workspace_id"),
                email=payload.get("email"),
                features=payload.get("features", demo_features),
                permissions=payload.get("permissions", {}),
                permissions_etag=payload.get("permissions_etag", "v1")
            )
            
            logger.debug(
                f"JWT auth successful for user {user.id} using {algorithm}",
                extra={"tenant_id": str(user.tenant_id), "user_id": str(user.id)}
            )
            
            return (user, token)
            
        except jwt.ExpiredSignatureError:
            logger.warning("JWT expired")
            raise AuthenticationFailed("Token has expired")
        except jwt.InvalidAudienceError:
            logger.warning("JWT invalid audience")
            raise AuthenticationFailed("Invalid token audience")
        except jwt.InvalidIssuerError:
            logger.warning("JWT invalid issuer")
            raise AuthenticationFailed("Invalid token issuer")
        except jwt.InvalidTokenError as e:
            logger.warning(f"JWT invalid: {e}")
            raise AuthenticationFailed(f"Invalid token: {e}")
        except Exception as e:
            logger.error(f"JWT authentication error: {e}", exc_info=True)
            raise AuthenticationFailed("Authentication failed")


class AegisUser:
    """Lightweight user object for Magellan with embedded claims"""
    def __init__(self, id, tenant_id, workspace_id, email, features, permissions, permissions_etag):
        self.id = id
        self.pk = id  # Django REST Framework expects pk attribute
        self.tenant_id = tenant_id
        self.workspace_id = workspace_id
        self.email = email
        self.features = features
        self.permissions = permissions
        self.permissions_etag = permissions_etag
        self.is_authenticated = True
    
    def __str__(self):
        return f"AegisUser({self.email})"

