"""
High-level security analysis interface for CyberSecGPT.
"""

from typing import Dict, List, Any, Optional
import logging
from ..models import CyberSecGPTModel

logger = logging.getLogger(__name__)


class SecurityAnalyzer:
    """
    High-level interface for performing cybersecurity analysis using CyberSecGPT.
    """
    
    def __init__(self, model_path: Optional[str] = None):
        """
        Initialize the Security Analyzer.
        
        Args:
            model_path: Path to a fine-tuned model, if None uses base model
        """
        self.model = CyberSecGPTModel()
        
        if model_path:
            self.model.load_model(model_path)
            logger.info(f"Loaded fine-tuned model from {model_path}")
        else:
            logger.info("Using base model for analysis")
    
    def analyze_threat(
        self, 
        threat_description: str,
        context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Perform comprehensive threat analysis.
        
        Args:
            threat_description: Description of the threat to analyze
            context: Additional context information
            
        Returns:
            Comprehensive threat analysis results
        """
        logger.info(f"Analyzing threat: {threat_description[:100]}...")
        
        # Get basic analysis from model
        analysis = self.model.analyze_threat(threat_description)
        
        # Enhance with additional analysis
        analysis.update({
            "threat_vectors": self._identify_threat_vectors(threat_description),
            "affected_assets": self._identify_affected_assets(threat_description),
            "attack_timeline": self._estimate_attack_timeline(threat_description),
            "business_impact": self._assess_business_impact(threat_description)
        })
        
        return analysis
    
    def assess_vulnerability(
        self,
        vulnerability_info: str,
        system_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Perform comprehensive vulnerability assessment.
        
        Args:
            vulnerability_info: Information about the vulnerability
            system_context: Context about the affected system
            
        Returns:
            Comprehensive vulnerability assessment
        """
        logger.info(f"Assessing vulnerability: {vulnerability_info[:100]}...")
        
        # Get basic assessment from model
        assessment = self.model.assess_vulnerability(vulnerability_info)
        
        # Enhance with additional analysis
        assessment.update({
            "exploitability": self._assess_exploitability(vulnerability_info),
            "attack_vectors": self._identify_attack_vectors(vulnerability_info),
            "remediation_priority": self._calculate_remediation_priority(assessment),
            "related_cves": self._find_related_cves(vulnerability_info)
        })
        
        return assessment
    
    def analyze_incident(
        self,
        incident_description: str,
        evidence: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Analyze a security incident and provide response recommendations.
        
        Args:
            incident_description: Description of the security incident
            evidence: List of evidence or indicators
            
        Returns:
            Incident analysis and response plan
        """
        logger.info(f"Analyzing incident: {incident_description[:100]}...")
        
        prompt = f"[INCIDENT] Analyze this security incident: {incident_description}"
        if evidence:
            prompt += f" Evidence: {'; '.join(evidence)}"
        prompt += " [/INCIDENT]"
        
        analysis = self.model.generate_response(prompt, max_new_tokens=512)
        
        return {
            "incident_description": incident_description,
            "evidence": evidence or [],
            "analysis": analysis,
            "incident_type": self._classify_incident_type(incident_description),
            "severity": self._assess_incident_severity(analysis),
            "response_steps": self._extract_response_steps(analysis),
            "containment_actions": self._suggest_containment_actions(incident_description),
            "investigation_leads": self._suggest_investigation_leads(incident_description, evidence)
        }
    
    def review_security_code(
        self,
        code_snippet: str,
        language: str = "python"
    ) -> Dict[str, Any]:
        """
        Review code for security vulnerabilities.
        
        Args:
            code_snippet: Code to review
            language: Programming language of the code
            
        Returns:
            Security code review results
        """
        logger.info(f"Reviewing {language} code for security issues...")
        
        prompt = f"Review this {language} code for security vulnerabilities:\n\n{code_snippet}\n\n" \
                f"Identify potential security issues and provide recommendations."
        
        review = self.model.generate_response(prompt, max_new_tokens=512)
        
        return {
            "code_snippet": code_snippet,
            "language": language,
            "review": review,
            "vulnerabilities": self._extract_vulnerabilities(review),
            "recommendations": self._extract_code_recommendations(review),
            "security_score": self._calculate_security_score(review)
        }
    
    def generate_security_recommendations(
        self,
        system_description: str,
        compliance_requirements: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Generate security recommendations for a system.
        
        Args:
            system_description: Description of the system
            compliance_requirements: List of compliance frameworks to consider
            
        Returns:
            Security recommendations
        """
        logger.info(f"Generating security recommendations for: {system_description[:100]}...")
        
        prompt = f"[RECOMMENDATION] Provide security recommendations for: {system_description}"
        if compliance_requirements:
            prompt += f" Consider compliance with: {', '.join(compliance_requirements)}"
        prompt += " [/RECOMMENDATION]"
        
        recommendations = self.model.generate_response(prompt, max_new_tokens=512)
        
        return {
            "system_description": system_description,
            "compliance_requirements": compliance_requirements or [],
            "recommendations": recommendations,
            "security_controls": self._extract_security_controls(recommendations),
            "implementation_priority": self._prioritize_implementations(recommendations),
            "estimated_effort": self._estimate_implementation_effort(recommendations)
        }
    
    def _identify_threat_vectors(self, threat_description: str) -> List[str]:
        """Identify potential threat vectors from description."""
        vectors = []
        threat_lower = threat_description.lower()
        
        vector_keywords = {
            "network": ["network", "tcp", "udp", "port", "protocol"],
            "web": ["web", "http", "https", "sql injection", "xss"],
            "email": ["email", "phishing", "spam", "attachment"],
            "malware": ["malware", "virus", "trojan", "ransomware"],
            "social": ["social engineering", "phishing", "pretexting"],
            "physical": ["physical", "usb", "device", "access"]
        }
        
        for vector, keywords in vector_keywords.items():
            if any(keyword in threat_lower for keyword in keywords):
                vectors.append(vector)
        
        return vectors if vectors else ["unknown"]
    
    def _identify_affected_assets(self, threat_description: str) -> List[str]:
        """Identify assets that might be affected by the threat."""
        assets = []
        threat_lower = threat_description.lower()
        
        asset_keywords = {
            "servers": ["server", "database", "web server"],
            "workstations": ["workstation", "desktop", "laptop"],
            "network": ["network", "router", "switch", "firewall"],
            "data": ["data", "database", "files", "documents"],
            "applications": ["application", "software", "service"]
        }
        
        for asset, keywords in asset_keywords.items():
            if any(keyword in threat_lower for keyword in keywords):
                assets.append(asset)
        
        return assets if assets else ["unknown"]
    
    def _estimate_attack_timeline(self, threat_description: str) -> str:
        """Estimate how quickly an attack might unfold."""
        threat_lower = threat_description.lower()
        
        if any(word in threat_lower for word in ["automated", "script", "bot"]):
            return "minutes to hours"
        elif any(word in threat_lower for word in ["manual", "targeted", "apt"]):
            return "days to weeks"
        elif any(word in threat_lower for word in ["persistent", "advanced"]):
            return "weeks to months"
        else:
            return "hours to days"
    
    def _assess_business_impact(self, threat_description: str) -> str:
        """Assess potential business impact of the threat."""
        threat_lower = threat_description.lower()
        
        if any(word in threat_lower for word in ["data breach", "ransomware", "critical"]):
            return "high - potential for significant business disruption"
        elif any(word in threat_lower for word in ["service disruption", "downtime"]):
            return "medium - operational impact expected"
        else:
            return "low to medium - limited business impact"
    
    def _assess_exploitability(self, vulnerability_info: str) -> str:
        """Assess how easily a vulnerability can be exploited."""
        vuln_lower = vulnerability_info.lower()
        
        if any(word in vuln_lower for word in ["remote", "unauthenticated", "public exploit"]):
            return "high - easily exploitable"
        elif any(word in vuln_lower for word in ["authenticated", "local", "complex"]):
            return "medium - requires specific conditions"
        else:
            return "low - difficult to exploit"
    
    def _identify_attack_vectors(self, vulnerability_info: str) -> List[str]:
        """Identify possible attack vectors for a vulnerability."""
        vectors = []
        vuln_lower = vulnerability_info.lower()
        
        if "remote" in vuln_lower:
            vectors.append("remote network access")
        if "local" in vuln_lower:
            vectors.append("local system access")
        if "web" in vuln_lower:
            vectors.append("web application")
        if "email" in vuln_lower:
            vectors.append("email-based attack")
        
        return vectors if vectors else ["undefined"]
    
    def _calculate_remediation_priority(self, assessment: Dict[str, Any]) -> str:
        """Calculate remediation priority based on assessment."""
        severity = assessment.get('severity', 'unknown')
        cvss_score = assessment.get('cvss_estimate', 0)
        
        if severity == "critical" or (cvss_score and cvss_score >= 9.0):
            return "immediate - patch within 24 hours"
        elif severity == "high" or (cvss_score and cvss_score >= 7.0):
            return "urgent - patch within 7 days"
        elif severity == "medium" or (cvss_score and cvss_score >= 4.0):
            return "standard - patch within 30 days"
        else:
            return "low - patch during next maintenance window"
    
    def _find_related_cves(self, vulnerability_info: str) -> List[str]:
        """Find related CVEs (placeholder implementation)."""
        # In a real implementation, this would query CVE databases
        return ["CVE-2023-XXXX", "CVE-2023-YYYY"]
    
    def _classify_incident_type(self, incident_description: str) -> str:
        """Classify the type of security incident."""
        incident_lower = incident_description.lower()
        
        incident_types = {
            "malware": ["malware", "virus", "trojan", "ransomware"],
            "data_breach": ["data breach", "data leak", "unauthorized access"],
            "phishing": ["phishing", "social engineering", "email attack"],
            "dos": ["dos", "ddos", "denial of service"],
            "insider_threat": ["insider", "employee", "internal"],
            "network_intrusion": ["intrusion", "unauthorized network", "lateral movement"]
        }
        
        for incident_type, keywords in incident_types.items():
            if any(keyword in incident_lower for keyword in keywords):
                return incident_type
        
        return "unknown"
    
    def _assess_incident_severity(self, analysis: str) -> str:
        """Assess incident severity from analysis."""
        analysis_lower = analysis.lower()
        
        if any(word in analysis_lower for word in ["critical", "severe", "major breach"]):
            return "critical"
        elif any(word in analysis_lower for word in ["high", "significant", "important"]):
            return "high"
        elif any(word in analysis_lower for word in ["medium", "moderate"]):
            return "medium"
        else:
            return "low"
    
    def _extract_response_steps(self, analysis: str) -> List[str]:
        """Extract response steps from incident analysis."""
        # Simple extraction - in practice would be more sophisticated
        steps = []
        
        if "contain" in analysis.lower():
            steps.append("Contain the incident")
        if "isolate" in analysis.lower():
            steps.append("Isolate affected systems")
        if "investigate" in analysis.lower():
            steps.append("Conduct investigation")
        if "notify" in analysis.lower():
            steps.append("Notify stakeholders")
        if "remediate" in analysis.lower():
            steps.append("Implement remediation")
        
        return steps if steps else ["Follow standard incident response procedures"]
    
    def _suggest_containment_actions(self, incident_description: str) -> List[str]:
        """Suggest immediate containment actions."""
        actions = []
        incident_lower = incident_description.lower()
        
        if "network" in incident_lower:
            actions.append("Isolate affected network segments")
        if "malware" in incident_lower:
            actions.append("Disconnect infected systems from network")
        if "data" in incident_lower:
            actions.append("Secure and preserve evidence")
        if "user" in incident_lower:
            actions.append("Disable affected user accounts")
        
        return actions if actions else ["Assess situation and plan containment"]
    
    def _suggest_investigation_leads(
        self, 
        incident_description: str, 
        evidence: Optional[List[str]]
    ) -> List[str]:
        """Suggest investigation leads and areas to examine."""
        leads = []
        
        leads.append("Review system logs and security events")
        leads.append("Analyze network traffic patterns")
        leads.append("Check for indicators of compromise")
        
        if evidence:
            leads.append("Forensic analysis of provided evidence")
        
        return leads
    
    def _extract_vulnerabilities(self, review: str) -> List[str]:
        """Extract vulnerabilities from code review."""
        vulnerabilities = []
        review_lower = review.lower()
        
        vuln_keywords = {
            "SQL Injection": ["sql injection", "sql", "query"],
            "XSS": ["xss", "cross-site scripting", "script injection"],
            "Buffer Overflow": ["buffer overflow", "buffer", "overflow"],
            "Input Validation": ["input validation", "validation", "sanitization"],
            "Authentication": ["authentication", "auth", "login"],
            "Authorization": ["authorization", "access control", "permission"]
        }
        
        for vuln, keywords in vuln_keywords.items():
            if any(keyword in review_lower for keyword in keywords):
                vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def _extract_code_recommendations(self, review: str) -> List[str]:
        """Extract code recommendations from review."""
        recommendations = []
        review_lower = review.lower()
        
        if "sanitize" in review_lower:
            recommendations.append("Sanitize user input")
        if "validate" in review_lower:
            recommendations.append("Implement input validation")
        if "encrypt" in review_lower:
            recommendations.append("Use proper encryption")
        if "authentication" in review_lower:
            recommendations.append("Strengthen authentication")
        
        return recommendations if recommendations else ["Follow secure coding practices"]
    
    def _calculate_security_score(self, review: str) -> int:
        """Calculate a security score based on the review (0-100)."""
        issues = len(self._extract_vulnerabilities(review))
        
        if issues == 0:
            return 95
        elif issues <= 2:
            return 75
        elif issues <= 4:
            return 50
        else:
            return 25
    
    def _extract_security_controls(self, recommendations: str) -> List[str]:
        """Extract security controls from recommendations."""
        controls = []
        rec_lower = recommendations.lower()
        
        control_keywords = {
            "Access Control": ["access control", "authentication", "authorization"],
            "Encryption": ["encryption", "encrypt", "crypto"],
            "Monitoring": ["monitoring", "logging", "audit"],
            "Network Security": ["firewall", "network", "segmentation"],
            "Patch Management": ["patch", "update", "vulnerability management"]
        }
        
        for control, keywords in control_keywords.items():
            if any(keyword in rec_lower for keyword in keywords):
                controls.append(control)
        
        return controls
    
    def _prioritize_implementations(self, recommendations: str) -> List[str]:
        """Prioritize implementation of recommendations."""
        return [
            "High Priority: Critical security controls",
            "Medium Priority: Standard security measures", 
            "Low Priority: Additional hardening measures"
        ]
    
    def _estimate_implementation_effort(self, recommendations: str) -> str:
        """Estimate effort required for implementation."""
        rec_lower = recommendations.lower()
        
        if any(word in rec_lower for word in ["complex", "major", "significant"]):
            return "High effort - 2-6 months"
        elif any(word in rec_lower for word in ["moderate", "standard"]):
            return "Medium effort - 2-8 weeks"
        else:
            return "Low effort - 1-4 weeks"
