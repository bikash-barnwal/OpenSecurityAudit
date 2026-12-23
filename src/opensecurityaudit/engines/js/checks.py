"""Login and role checks, recognised by the names people give them."""

from __future__ import annotations

import re


def body_checks(text: str) -> list[str]:
    """Calls or tests in the handler that look like a login or role check."""
    found = re.findall(r"\b(auth|getServerSession|getSession|currentUser|getUser|requireAuth|requireUser|requireRole|requireAdmin|verifyToken|verifySession|validateRequest|getToken|withAuth|assertCan\w*|assert(?:Staff|Admin|User)\w*|can[A-Z]\w+|ensure[A-Z]\w+|require[A-Z]\w+|authorize\w*|authenticate\w*|checkAuth\w*|check(?:Permission|Role|Access)\w*|verify(?:Jwt|JWT|Auth)\w*|jwtVerify|getAuth|isAuthenticated|isAdmin|unstable_getServerSession)\s*\(", text)
    found += re.findall(r"\b((?:req|request|ctx|c)\.(?:user|session|auth|userId|jwtVerify|isAuthenticated)|session\.user|locals\.user)\b", text)
    return sorted(set(found))[:5]
