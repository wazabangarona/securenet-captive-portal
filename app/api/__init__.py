"""
═══════════════════════════════════════════════════════════════════════════════
 SecureNet REST API v1
═══════════════════════════════════════════════════════════════════════════════

Documentation interactive : /api/docs
Authentification : JWT (Bearer token)
"""

from flask import Blueprint
from flask_restx import Api

api_bp = Blueprint('api', __name__, url_prefix='/api/v1')

# ── Configuration Swagger / OpenAPI ───────────────────────────

authorizations = {
    'Bearer': {
        'type': 'apiKey',
        'in':   'header',
        'name': 'Authorization',
        'description': 'JWT token au format : Bearer <token>',
    }
}

api = Api(
    api_bp,
    version='1.0',
    title='SecureNet API',
    description="""
**API REST officielle de SecureNet Captive Portal**

Cette API permet d'intégrer SecureNet avec des systèmes tiers :
- Applications mobiles
- Systèmes RH / Active Directory
- Outils de monitoring (Grafana, Prometheus)
- Dashboards personnalisés
- Scripts d'automatisation

### 🔐 Authentification

1. Obtenez un token via `POST /api/v1/auth/login`
2. Incluez-le dans chaque requête : `Authorization: Bearer <token>`
3. Renouvelez-le via `POST /api/v1/auth/refresh` avant expiration

### 📊 Quotas
- 100 requêtes par minute par token
- Token d'accès : 1 heure de validité
- Refresh token : 30 jours
    """,
    doc='/docs',
    authorizations=authorizations,
    security='Bearer',
)

# ── Namespaces (groupes d'endpoints) ──────────────────────────

from app.api.endpoints.auth      import ns as auth_ns
from app.api.endpoints.users     import ns as users_ns
from app.api.endpoints.sessions  import ns as sessions_ns
from app.api.endpoints.tickets   import ns as tickets_ns
from app.api.endpoints.stats     import ns as stats_ns
from app.api.endpoints.security  import ns as security_ns

api.add_namespace(auth_ns,     path='/auth')
api.add_namespace(users_ns,    path='/users')
api.add_namespace(sessions_ns, path='/sessions')
api.add_namespace(tickets_ns,  path='/tickets')
api.add_namespace(stats_ns,    path='/stats')
api.add_namespace(security_ns, path='/security')
