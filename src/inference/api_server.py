"""
FastAPI server for CyberSecGPT inference.
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
import uvicorn
from .analyzer import SecurityAnalyzer
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title="CyberSecGPT API",
    description="AI-powered cybersecurity analysis and recommendations",
    version="0.1.0"
)

# Initialize security analyzer
analyzer = SecurityAnalyzer()

# Pydantic models for request/response
class ThreatAnalysisRequest(BaseModel):
    threat_description: str
    context: Optional[Dict[str, Any]] = None

class VulnerabilityAssessmentRequest(BaseModel):
    vulnerability_info: str
    system_context: Optional[Dict[str, Any]] = None

class IncidentAnalysisRequest(BaseModel):
    incident_description: str
    evidence: Optional[List[str]] = None

class CodeReviewRequest(BaseModel):
    code_snippet: str
    language: str = "python"

class SecurityRecommendationRequest(BaseModel):
    system_description: str
    compliance_requirements: Optional[List[str]] = None

class GeneralAnalysisRequest(BaseModel):
    prompt: str
    max_tokens: int = 256


@app.get("/")
async def root():
    """Root endpoint with API information."""
    return {
        "message": "CyberSecGPT API",
        "version": "0.1.0",
        "description": "AI-powered cybersecurity analysis and recommendations",
        "endpoints": [
            "/analyze/threat",
            "/assess/vulnerability", 
            "/analyze/incident",
            "/review/code",
            "/recommend/security",
            "/analyze/general"
        ]
    }

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "CyberSecGPT"}

@app.post("/analyze/threat")
async def analyze_threat(request: ThreatAnalysisRequest):
    """
    Analyze a cybersecurity threat.
    
    Returns comprehensive threat analysis including severity, recommendations,
    and potential impact assessment.
    """
    try:
        logger.info(f"Analyzing threat: {request.threat_description[:100]}...")
        result = analyzer.analyze_threat(
            request.threat_description,
            request.context
        )
        return {"success": True, "analysis": result}
    except Exception as e:
        logger.error(f"Error analyzing threat: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/assess/vulnerability")
async def assess_vulnerability(request: VulnerabilityAssessmentRequest):
    """
    Assess a security vulnerability.
    
    Returns vulnerability assessment including CVSS estimation,
    exploitability analysis, and mitigation recommendations.
    """
    try:
        logger.info(f"Assessing vulnerability: {request.vulnerability_info[:100]}...")
        result = analyzer.assess_vulnerability(
            request.vulnerability_info,
            request.system_context
        )
        return {"success": True, "assessment": result}
    except Exception as e:
        logger.error(f"Error assessing vulnerability: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/analyze/incident")
async def analyze_incident(request: IncidentAnalysisRequest):
    """
    Analyze a security incident.
    
    Returns incident analysis including classification, severity assessment,
    and response recommendations.
    """
    try:
        logger.info(f"Analyzing incident: {request.incident_description[:100]}...")
        result = analyzer.analyze_incident(
            request.incident_description,
            request.evidence
        )
        return {"success": True, "analysis": result}
    except Exception as e:
        logger.error(f"Error analyzing incident: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/review/code")
async def review_code(request: CodeReviewRequest):
    """
    Review code for security vulnerabilities.
    
    Returns security code review with identified vulnerabilities,
    security score, and remediation recommendations.
    """
    try:
        logger.info(f"Reviewing {request.language} code for security issues...")
        result = analyzer.review_security_code(
            request.code_snippet,
            request.language
        )
        return {"success": True, "review": result}
    except Exception as e:
        logger.error(f"Error reviewing code: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/recommend/security")
async def recommend_security(request: SecurityRecommendationRequest):
    """
    Generate security recommendations for a system.
    
    Returns comprehensive security recommendations including
    controls, implementation priorities, and effort estimates.
    """
    try:
        logger.info(f"Generating security recommendations for: {request.system_description[:100]}...")
        result = analyzer.generate_security_recommendations(
            request.system_description,
            request.compliance_requirements
        )
        return {"success": True, "recommendations": result}
    except Exception as e:
        logger.error(f"Error generating recommendations: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/analyze/general")
async def analyze_general(request: GeneralAnalysisRequest):
    """
    General cybersecurity analysis endpoint.
    
    Accepts any cybersecurity-related prompt and returns AI-generated analysis.
    """
    try:
        logger.info(f"General analysis for prompt: {request.prompt[:100]}...")
        response = analyzer.model.generate_response(
            request.prompt,
            max_new_tokens=request.max_tokens
        )
        return {"success": True, "response": response}
    except Exception as e:
        logger.error(f"Error in general analysis: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/capabilities")
async def get_capabilities():
    """
    Get information about CyberSecGPT capabilities.
    """
    return {
        "capabilities": [
            "Threat analysis and classification",
            "Vulnerability assessment and scoring", 
            "Security incident analysis and response",
            "Security code review and recommendations",
            "Security architecture recommendations",
            "Compliance guidance and best practices",
            "Malware analysis and detection",
            "Risk assessment and mitigation strategies"
        ],
        "supported_formats": [
            "Natural language descriptions",
            "Technical specifications",
            "Code snippets (multiple languages)",
            "Log entries and indicators",
            "CVE and vulnerability data"
        ],
        "analysis_types": [
            "Real-time threat detection",
            "Proactive vulnerability assessment", 
            "Incident response planning",
            "Security architecture review",
            "Compliance gap analysis"
        ]
    }

if __name__ == "__main__":
    uvicorn.run(
        "api_server:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )
