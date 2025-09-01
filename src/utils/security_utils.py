"""
Security utilities for CyberSecGPT.
"""

import hashlib
import re
import ipaddress
import urllib.parse
from typing import List, Dict, Any, Optional, Union
import logging
from pathlib import Path
import json

logger = logging.getLogger(__name__)


class SecurityUtils:
    """
    Utility functions for cybersecurity analysis and data processing.
    """
    
    @staticmethod
    def extract_indicators_of_compromise(text: str) -> Dict[str, List[str]]:
        """
        Extract Indicators of Compromise (IOCs) from text.
        
        Args:
            text: Text to extract IOCs from
            
        Returns:
            Dictionary with IOC types and their values
        """
        iocs = {
            "ip_addresses": [],
            "domains": [], 
            "urls": [],
            "file_hashes": [],
            "email_addresses": [],
            "file_paths": []
        }
        
        # IP addresses (IPv4 and IPv6)
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        iocs["ip_addresses"] = re.findall(ip_pattern, text)
        
        # Domain names
        domain_pattern = r'\b[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}\b'
        potential_domains = re.findall(domain_pattern, text)
        iocs["domains"] = [match[0] + match[1] + match[2] for match in potential_domains if match]
        
        # URLs
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        iocs["urls"] = re.findall(url_pattern, text)
        
        # File hashes (MD5, SHA1, SHA256)
        hash_patterns = {
            "md5": r'\b[a-fA-F0-9]{32}\b',
            "sha1": r'\b[a-fA-F0-9]{40}\b', 
            "sha256": r'\b[a-fA-F0-9]{64}\b'
        }
        
        for hash_type, pattern in hash_patterns.items():
            hashes = re.findall(pattern, text)
            iocs["file_hashes"].extend([f"{h} ({hash_type})" for h in hashes])
        
        # Email addresses
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        iocs["email_addresses"] = re.findall(email_pattern, text)
        
        # File paths (Windows and Unix)
        path_patterns = [
            r'[C-Z]:\\[^\s<>"{}|\\^`\[\]]*',  # Windows paths
            r'/[^\s<>"{}|\\^`\[\]]*'  # Unix paths
        ]
        
        for pattern in path_patterns:
            paths = re.findall(pattern, text)
            iocs["file_paths"].extend(paths)
        
        return iocs
    
    @staticmethod
    def validate_ip_address(ip: str) -> Dict[str, Any]:
        """
        Validate and analyze an IP address.
        
        Args:
            ip: IP address to validate
            
        Returns:
            Dictionary with validation results and analysis
        """
        try:
            ip_obj = ipaddress.ip_address(ip)
            
            analysis = {
                "valid": True,
                "version": ip_obj.version,
                "is_private": ip_obj.is_private,
                "is_loopback": ip_obj.is_loopback,
                "is_multicast": ip_obj.is_multicast,
                "is_reserved": ip_obj.is_reserved,
                "compressed": str(ip_obj),
                "exploded": ip_obj.exploded if ip_obj.version == 6 else str(ip_obj)
            }
            
            # Additional IPv4 analysis
            if ip_obj.version == 4:
                analysis.update({
                    "is_link_local": ip_obj.is_link_local,
                    "network_class": SecurityUtils._get_ipv4_class(ip_obj)
                })
            
            return analysis
            
        except ValueError as e:
            return {
                "valid": False,
                "error": str(e)
            }
    
    @staticmethod
    def _get_ipv4_class(ip_obj) -> str:
        """Get the class of an IPv4 address."""
        first_octet = int(str(ip_obj).split('.')[0])
        
        if 1 <= first_octet <= 126:
            return "A"
        elif 128 <= first_octet <= 191:
            return "B"
        elif 192 <= first_octet <= 223:
            return "C"
        elif 224 <= first_octet <= 239:
            return "D (Multicast)"
        elif 240 <= first_octet <= 255:
            return "E (Reserved)"
        else:
            return "Unknown"
    
    @staticmethod
    def analyze_url(url: str) -> Dict[str, Any]:
        """
        Analyze a URL for security characteristics.
        
        Args:
            url: URL to analyze
            
        Returns:
            Dictionary with URL analysis results
        """
        try:
            parsed = urllib.parse.urlparse(url)
            
            analysis = {
                "valid": True,
                "scheme": parsed.scheme,
                "netloc": parsed.netloc,
                "path": parsed.path,
                "params": parsed.params,
                "query": parsed.query,
                "fragment": parsed.fragment,
                "suspicious_indicators": []
            }
            
            # Check for suspicious indicators
            suspicious_patterns = [
                (r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', "IP address in URL"),
                (r'[a-z0-9]{20,}', "Long random string"),
                (r'\.tk$|\.ml$|\.ga$|\.cf$', "Suspicious TLD"),
                (r'bit\.ly|tinyurl|short', "URL shortener"),
                (r'[0-9]{4,}', "Port number specified")
            ]
            
            for pattern, description in suspicious_patterns:
                if re.search(pattern, url, re.IGNORECASE):
                    analysis["suspicious_indicators"].append(description)
            
            # Security assessment
            if parsed.scheme == "https":
                analysis["encryption"] = "Encrypted (HTTPS)"
            elif parsed.scheme == "http":
                analysis["encryption"] = "Unencrypted (HTTP)"
                analysis["suspicious_indicators"].append("Unencrypted connection")
            
            return analysis
            
        except Exception as e:
            return {
                "valid": False,
                "error": str(e)
            }
    
    @staticmethod
    def calculate_file_hash(file_path: str, algorithm: str = "sha256") -> str:
        """
        Calculate hash of a file.
        
        Args:
            file_path: Path to the file
            algorithm: Hash algorithm (md5, sha1, sha256)
            
        Returns:
            File hash as hexadecimal string
        """
        try:
            hash_obj = hashlib.new(algorithm)
            
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_obj.update(chunk)
            
            return hash_obj.hexdigest()
            
        except Exception as e:
            logger.error(f"Error calculating file hash: {str(e)}")
            return ""
    
    @staticmethod
    def assess_password_strength(password: str) -> Dict[str, Any]:
        """
        Assess the strength of a password.
        
        Args:
            password: Password to assess
            
        Returns:
            Dictionary with password strength analysis
        """
        assessment = {
            "length": len(password),
            "score": 0,
            "strength": "Very Weak",
            "issues": [],
            "suggestions": []
        }
        
        # Length check
        if len(password) >= 12:
            assessment["score"] += 2
        elif len(password) >= 8:
            assessment["score"] += 1
        else:
            assessment["issues"].append("Password too short")
            assessment["suggestions"].append("Use at least 12 characters")
        
        # Character variety checks
        checks = [
            (r'[a-z]', "lowercase letters", "Add lowercase letters"),
            (r'[A-Z]', "uppercase letters", "Add uppercase letters"),
            (r'[0-9]', "numbers", "Add numbers"),
            (r'[!@#$%^&*(),.?":{}|<>]', "special characters", "Add special characters")
        ]
        
        for pattern, char_type, suggestion in checks:
            if re.search(pattern, password):
                assessment["score"] += 1
            else:
                assessment["issues"].append(f"No {char_type}")
                assessment["suggestions"].append(suggestion)
        
        # Common password patterns
        common_patterns = [
            (r'12345|password|qwerty', "Common password pattern"),
            (r'(.)\1{2,}', "Repeated characters"),
            (r'(012|123|234|345|456|567|678|789|890)', "Sequential numbers"),
            (r'(abc|bcd|cde|def)', "Sequential letters")
        ]
        
        for pattern, issue in common_patterns:
            if re.search(pattern, password.lower()):
                assessment["issues"].append(issue)
                assessment["score"] -= 1
        
        # Determine strength
        if assessment["score"] >= 6:
            assessment["strength"] = "Very Strong"
        elif assessment["score"] >= 5:
            assessment["strength"] = "Strong"
        elif assessment["score"] >= 3:
            assessment["strength"] = "Medium"
        elif assessment["score"] >= 1:
            assessment["strength"] = "Weak"
        
        return assessment
    
    @staticmethod
    def classify_attack_type(description: str) -> Dict[str, Any]:
        """
        Classify the type of cyber attack based on description.
        
        Args:
            description: Attack description
            
        Returns:
            Dictionary with attack classification
        """
        description_lower = description.lower()
        
        attack_patterns = {
            "malware": ["malware", "virus", "trojan", "worm", "spyware", "adware"],
            "phishing": ["phishing", "spear phishing", "email fraud", "social engineering"],
            "dos": ["dos", "ddos", "denial of service", "flood", "amplification"],
            "injection": ["sql injection", "command injection", "code injection", "xss"],
            "brute_force": ["brute force", "password attack", "credential stuffing"],
            "mitm": ["man in the middle", "mitm", "eavesdropping", "interception"],
            "privilege_escalation": ["privilege escalation", "elevation", "admin access"],
            "data_breach": ["data breach", "data leak", "unauthorized access", "exfiltration"],
            "ransomware": ["ransomware", "crypto locker", "encryption attack"],
            "advanced_persistent_threat": ["apt", "advanced persistent threat", "targeted attack"]
        }
        
        matched_types = []
        confidence_scores = {}
        
        for attack_type, keywords in attack_patterns.items():
            matches = sum(1 for keyword in keywords if keyword in description_lower)
            if matches > 0:
                matched_types.append(attack_type)
                confidence_scores[attack_type] = matches / len(keywords)
        
        # Determine primary attack type
        primary_type = max(confidence_scores.keys(), key=confidence_scores.get) if confidence_scores else "unknown"
        
        return {
            "primary_type": primary_type,
            "all_matches": matched_types,
            "confidence_scores": confidence_scores,
            "description_length": len(description)
        }
    
    @staticmethod
    def generate_security_report(analysis_results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Generate a comprehensive security report from analysis results.
        
        Args:
            analysis_results: List of analysis result dictionaries
            
        Returns:
            Comprehensive security report
        """
        report = {
            "timestamp": SecurityUtils._get_timestamp(),
            "total_analyses": len(analysis_results),
            "summary": {
                "critical_issues": 0,
                "high_issues": 0,
                "medium_issues": 0,
                "low_issues": 0
            },
            "threat_types": {},
            "recommendations": [],
            "risk_score": 0
        }
        
        for result in analysis_results:
            # Count severity levels
            severity = result.get("severity", "unknown").lower()
            if severity in ["critical", "severe"]:
                report["summary"]["critical_issues"] += 1
            elif severity == "high":
                report["summary"]["high_issues"] += 1
            elif severity == "medium":
                report["summary"]["medium_issues"] += 1
            elif severity == "low":
                report["summary"]["low_issues"] += 1
            
            # Collect threat types
            threat_type = result.get("threat_type", result.get("incident_type", "unknown"))
            if threat_type != "unknown":
                report["threat_types"][threat_type] = report["threat_types"].get(threat_type, 0) + 1
            
            # Collect recommendations
            recommendations = result.get("recommendations", [])
            if isinstance(recommendations, list):
                report["recommendations"].extend(recommendations)
            elif isinstance(recommendations, str):
                report["recommendations"].append(recommendations)
        
        # Calculate risk score (0-100)
        critical_weight = 40
        high_weight = 25
        medium_weight = 15
        low_weight = 5
        
        report["risk_score"] = min(100, 
            report["summary"]["critical_issues"] * critical_weight +
            report["summary"]["high_issues"] * high_weight +
            report["summary"]["medium_issues"] * medium_weight +
            report["summary"]["low_issues"] * low_weight
        )
        
        # Remove duplicate recommendations
        report["recommendations"] = list(set(report["recommendations"]))
        
        return report
    
    @staticmethod
    def _get_timestamp() -> str:
        """Get current timestamp in ISO format."""
        from datetime import datetime
        return datetime.now().isoformat()
    
    @staticmethod
    def save_analysis_results(results: Dict[str, Any], filename: str):
        """
        Save analysis results to a JSON file.
        
        Args:
            results: Analysis results to save
            filename: Output filename
        """
        try:
            with open(filename, 'w') as f:
                json.dump(results, f, indent=2, default=str)
            logger.info(f"Analysis results saved to {filename}")
        except Exception as e:
            logger.error(f"Error saving analysis results: {str(e)}")
    
    @staticmethod
    def load_analysis_results(filename: str) -> Dict[str, Any]:
        """
        Load analysis results from a JSON file.
        
        Args:
            filename: Input filename
            
        Returns:
            Loaded analysis results
        """
        try:
            with open(filename, 'r') as f:
                results = json.load(f)
            logger.info(f"Analysis results loaded from {filename}")
            return results
        except Exception as e:
            logger.error(f"Error loading analysis results: {str(e)}")
            return {}
