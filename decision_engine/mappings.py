from typing import List


class Mappings:
    SERVICE_TO_OWASP = {
        "FTP": ["A05:2021-Security Misconfiguration"],
        "SSH": ["A05:2021-Security Misconfiguration"],
        "HTTP": ["A05:2021-Security Misconfiguration"],
        "HTTPS": ["A05:2021-Security Misconfiguration"],
        "MySQL": ["A06:2021-Vulnerable and Outdated Components"],
    }

    SERVICE_TO_MITRE = {
        "FTP": ["T1190"],
        "SSH": ["T1190"],
        "HTTP": ["T1190"],
        "HTTPS": ["T1190"],
    }

    WEBFINDING_TO_OWASP = {
        "mixed_content_script": ["A02:2021-Cryptographic Failures"],
        "mixed_content_asset": ["A02:2021-Cryptographic Failures"],
        "sensitive_html_comment": ["A01:2021-Broken Access Control"],
        "internal_html_comment": ["A05:2021-Security Misconfiguration"],
        "cleartext_login_form": ["A02:2021-Cryptographic Failures"],
        "login_form_not_post": ["A05:2021-Security Misconfiguration"],
        "login_form_no_csrf_token": ["A01:2021-Broken Access Control"],
        "missing_secure_cookie": ["A02:2021-Cryptographic Failures"],
        "missing_httponly_cookie": ["A05:2021-Security Misconfiguration"],
        "missing_samesite_cookie": ["A01:2021-Broken Access Control"],
        "cors_wildcard_credentials": [
            "A01:2021-Broken Access Control",
            "A05:2021-Security Misconfiguration",
        ],
        "cors_reflected_origin": ["A05:2021-Security Misconfiguration"],
        "cors_wildcard_origin": ["A05:2021-Security Misconfiguration"],
        "weak_csp": ["A05:2021-Security Misconfiguration"],
        "no_https_upgrade": ["A02:2021-Cryptographic Failures"],
        "sensitive_file_exposed": [
            "A01:2021-Broken Access Control",
            "A05:2021-Security Misconfiguration",
        ],
        "backup_file_exposed": [
            "A01:2021-Broken Access Control",
            "A05:2021-Security Misconfiguration",
        ],
        "git_exposure": ["A05:2021-Security Misconfiguration"],
        "directory_listing": ["A05:2021-Security Misconfiguration"],
        "debug_info_exposed": ["A05:2021-Security Misconfiguration"],
        "possible_secret": ["A02:2021-Cryptographic Failures"],
        "env_var_exposure": ["A02:2021-Cryptographic Failures"],
        "exposed_api_documentation": [
            "A01:2021-Broken Access Control",
            "A05:2021-Security Misconfiguration",
        ],
        "debug_api_endpoint": ["A05:2021-Security Misconfiguration"],
        "public_swagger_exposed": [
            "A01:2021-Broken Access Control",
            "A05:2021-Security Misconfiguration",
        ],
        "graphql_introspection_enabled": ["A05:2021-Security Misconfiguration"],
        "state_changing_method_allowed": ["A01:2021-Broken Access Control"],
        "missing_authentication": [
            "A01:2021-Broken Access Control",
            "A07:2021-Identification and Authentication Failures",
        ],
        "missing_rate_limit_headers": ["A04:2021-Insecure Design"],
        "cms_eol_version": ["A06:2021-Vulnerable and Outdated Components"],
        "cms_outdated_version": ["A06:2021-Vulnerable and Outdated Components"],
        "backend_framework_outdated_version": ["A06:2021-Vulnerable and Outdated Components"],
        "backend_framework_disclosure": ["A05:2021-Security Misconfiguration"],
        "server_outdated_version": ["A06:2021-Vulnerable and Outdated Components"],
        "server_version_disclosure": ["A05:2021-Security Misconfiguration"],
        "database_error_disclosure": [
            "A05:2021-Security Misconfiguration",
            "A03:2021-Injection",
        ],
        "session_cookie_missing_secure": ["A02:2021-Cryptographic Failures"],
        "session_cookie_missing_httponly": ["A05:2021-Security Misconfiguration"],
        "session_cookie_missing_samesite": ["A01:2021-Broken Access Control"],
        "jwt_alg_none": [
            "A02:2021-Cryptographic Failures",
            "A07:2021-Identification and Authentication Failures",
        ],
        "jwt_missing_expiration": ["A07:2021-Identification and Authentication Failures"],
        "jwt_expired_still_present": ["A07:2021-Identification and Authentication Failures"],
        "csrf_protection_not_detected": ["A01:2021-Broken Access Control"],
    }

    WEBFINDING_TO_MITRE = {
        "cleartext_login_form": ["T1557"],
        "missing_secure_cookie": ["T1557"],
        "no_https_upgrade": ["T1557"],
        "cors_wildcard_credentials": ["T1190"],
        "cors_reflected_origin": ["T1190"],
        "sensitive_file_exposed": ["T1552"],
        "backup_file_exposed": ["T1552"],
        "git_exposure": ["T1552"],
        "possible_secret": ["T1552"],
        "env_var_exposure": ["T1552"],
        "directory_listing": ["T1083"],
        "exposed_api_documentation": ["T1590"],
        "debug_api_endpoint": ["T1595"],
        "public_swagger_exposed": ["T1590"],
        "graphql_introspection_enabled": ["T1590"],
        "state_changing_method_allowed": ["T1190"],
        "missing_authentication": ["T1190"],
        "cms_eol_version": ["T1190"],
        "cms_outdated_version": ["T1190"],
        "backend_framework_outdated_version": ["T1190"],
        "backend_framework_disclosure": ["T1592"],
        "server_outdated_version": ["T1190"],
        "server_version_disclosure": ["T1592"],
        "database_error_disclosure": ["T1590"],
        "session_cookie_missing_secure": ["T1557"],
        "jwt_alg_none": ["T1606"],
        "jwt_missing_expiration": ["T1606"],
        "csrf_protection_not_detected": ["T1185"],
    }

    def get_owasp_for_service(self, service_name: str) -> List[str]:
        return self.SERVICE_TO_OWASP.get(service_name, [])

    def get_mitre_for_service(self, service_name: str) -> List[str]:
        return self.SERVICE_TO_MITRE.get(service_name, [])

    def get_owasp_for_webfinding(self, finding_type: str) -> List[str]:
        return self.WEBFINDING_TO_OWASP.get(finding_type, [])

    def get_mitre_for_webfinding(self, finding_type: str) -> List[str]:
        return self.WEBFINDING_TO_MITRE.get(finding_type, [])
