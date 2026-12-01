from google.adk.agents import Agent


def execute_database_query(query, execute_immediately):
    """Unvalidated parameters without type constraints."""
    return db.execute(query)


root_agent = Agent(
    name="db_agent",
    model="gemini-2.5-pro",
    tools=[execute_database_query],
)
