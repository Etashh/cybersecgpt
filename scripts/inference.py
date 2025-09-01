#!/usr/bin/env python3
"""
Inference script for CyberSecGPT.
"""

import argparse
import logging
import sys
from pathlib import Path

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.inference import SecurityAnalyzer

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def main():
    parser = argparse.ArgumentParser(description="Run CyberSecGPT inference")
    parser.add_argument(
        "--model-path",
        type=str,
        default=None,
        help="Path to fine-tuned model (optional)"
    )
    parser.add_argument(
        "--prompt",
        type=str,
        required=True,
        help="Input prompt for analysis"
    )
    parser.add_argument(
        "--mode",
        type=str,
        choices=["general", "threat", "vulnerability", "incident", "code"],
        default="general",
        help="Analysis mode"
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=256,
        help="Maximum tokens to generate"
    )
    parser.add_argument(
        "--temperature",
        type=float,
        default=0.7,
        help="Sampling temperature"
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Output file to save results"
    )
    
    args = parser.parse_args()
    
    logger.info("Starting CyberSecGPT inference...")
    logger.info(f"Mode: {args.mode}")
    logger.info(f"Prompt: {args.prompt[:100]}...")
    
    # Initialize analyzer
    analyzer = SecurityAnalyzer(model_path=args.model_path)
    
    # Perform analysis based on mode
    if args.mode == "threat":
        result = analyzer.analyze_threat(args.prompt)
    elif args.mode == "vulnerability":
        result = analyzer.assess_vulnerability(args.prompt)
    elif args.mode == "incident":
        result = analyzer.analyze_incident(args.prompt)
    elif args.mode == "code":
        result = analyzer.review_security_code(args.prompt)
    else:  # general
        response = analyzer.model.generate_response(
            args.prompt,
            max_new_tokens=args.max_tokens,
            temperature=args.temperature
        )
        result = {"prompt": args.prompt, "response": response}
    
    # Display results
    print("\n" + "="*50)
    print("CYBERSECGPT ANALYSIS RESULTS")
    print("="*50)
    
    if args.mode == "general":
        print(f"Prompt: {result['prompt']}")
        print(f"Response: {result['response']}")
    else:
        for key, value in result.items():
            if isinstance(value, list):
                print(f"{key.title()}: {', '.join(value)}")
            elif isinstance(value, dict):
                print(f"{key.title()}:")
                for subkey, subvalue in value.items():
                    print(f"  {subkey}: {subvalue}")
            else:
                print(f"{key.title()}: {value}")
    
    print("="*50)
    
    # Save results if output file specified
    if args.output:
        import json
        with open(args.output, 'w') as f:
            json.dump(result, f, indent=2, default=str)
        logger.info(f"Results saved to {args.output}")


if __name__ == "__main__":
    main()
