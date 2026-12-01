"""
/src/core/llm_client.py

The main pipeline for all agents.
"""

import os
import json
from datetime import datetime, timezone
from dotenv import load_dotenv
from langchain_groq import ChatGroq
from langchain_anthropic import ChatAnthropic
from langchain_core.messages import SystemMessage, HumanMessage
from typing import Any

load_dotenv()  # Load environment variables from .env file

def get_llm_model():
    """
    Reads LLM_PROVIDER from .env and 
    returns the correct LangChain chat model
    """
    provider = os.getenv("LLM_PROVIDER", "groq") # Second parameter is the default provider

    
    if provider == "anthropic":
        return ChatAnthropic(
            model="claude-sonnet-5-5",
            api_key=os.getenv("ANTHROPIC_API_KEY"),
            max_tokens=15000
        )

    elif provider == "groq":
        return ChatGroq(
            model="openai/gpt-oss-120b",
            api_key=os.getenv("GROQ_API_KEY"),
            max_tokens=15000
        )

    else:
        raise ValueError(f"Unknown LLM Provider: '{provider}'. Please use groq or anthropic in your .env file.")


def call_llm(system_prompt: str, user_content: str, agent_name="unknown", parse_json=True) -> Any:
    # Main entry point for calling the LLM.

    model = get_llm_model()

    messages = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=user_content)
    ]

    # Call the LLM model with the system prompt and user content
    response = model.invoke(messages)

    # Handle both string and list content (Claude can return a list of blocks)
    content = response.content
    if isinstance(content, list):
        raw_text = "".join(
            block.get("text", "") if isinstance(block, dict) else str(block)
            for block in content
        )
    else:
        raw_text = content or ""

    # Clean the raw text from the LLM
    cleaned = raw_text.strip()

    if cleaned.startswith("```json"):
        cleaned = cleaned[7:] # Remove the opening JSON fence
    if cleaned.startswith("```"):
        cleaned = cleaned[3:] # Remove the opening JSON fence
    if cleaned.endswith("```"):
        cleaned = cleaned[:-3] # Remove the closing JSON fence

    cleaned = cleaned.strip()

    # Do not try to parse report output
    if not parse_json:
        log_llm_call(agent_name, system_prompt, user_content, raw_text, cleaned)
        return cleaned

    # parse the json output from llm
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        log_llm_call(agent_name, system_prompt, user_content, raw_text, None)
        raise

    log_llm_call(agent_name, system_prompt, user_content, raw_text, parsed)

    return parsed

def call_llm_with_retry(system_prompt: str, user_content: str, agent_name: str, max_attempts=3, parse_json=True) -> Any:
    """
    This uses call_llm() with a retry mechanism to handle JSON parsing errors.
    If the LLM returns invalid JSON, it will retry up to max_attempts times.
    Each retry will include a message to the LLM indicating that the previous response was invalid JSON.
    """
    retry_message = ""

    for attempt in range(1, max_attempts + 1):
        try:
            result = call_llm(system_prompt, user_content + retry_message, agent_name=agent_name, parse_json=parse_json)
            return result # successful call
        except json.JSONDecodeError as e:
            if attempt == max_attempts:
                raise RuntimeError(f"{agent_name}, failed after {max_attempts} attempts")
            retry_message = (
                "\n\n--- Correction Required ---\n"
                "Your previous response could not be parsed as valid JSON.\n"
                f"The ERROR was {e}\n"
                "REQUIREMENT: Return ONLY VALID JSON. No Markdown. No Explanation. No Code Fences.\n"
                "--- End of Correction ---"
            )


def log_llm_call(agent_name: str, system_prompt: str, user_content: str, raw_text: str, parsed: Any) -> None:
    """
    Appends the returned JSON output from the LLM
    as parsed text to the run.log file
    """
    # Make sure the output dir exists
    os.makedirs("output", exist_ok=True)

    entry = { 
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent": agent_name,
        "provider": os.getenv("LLM_PROVIDER", "unknown"),
        "system_prompt": system_prompt,
        "user_content": user_content,
        "raw_response": raw_text,
        "parsed_output": parsed,
        "success": parsed is not None
    }


    # Add to LLM Call log
    with open("output/run.log", "a") as file:
        file.write(json.dumps(entry) + "\n")


def load_prompt(filename: str) -> str:
    """
    Loads prompt file
    """
    path = os.path.join("prompts", filename)
    
    try:
        with open(path, "r") as file:
            return file.read()
    except FileNotFoundError:
        print(f"Error: the file {path} was not found.")
        raise
