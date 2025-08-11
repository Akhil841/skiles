from dotenv import load_dotenv

from typing import Annotated

from typing_extensions import TypedDict

from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_mcp_adapters.tools import load_mcp_tools


from langgraph.graph import StateGraph, START, END
from langgraph.graph.message import add_messages

from langgraph.prebuilt import ToolNode, tools_condition

from langgraph.checkpoint.memory import MemorySaver

from langchain_core.messages.ai import AIMessage

from langchain_core.messages.human import HumanMessage


class State(TypedDict):
    """
    Represents the state of the attacker.
    """

    messages: Annotated[list, add_messages]
    current_agent: str | None


class Attacker:
    def __init__(self, debug: bool = False):
        self.memory = MemorySaver()
        self.graph_builder = StateGraph(State)

        from langchain.chat_models import init_chat_model

        self.planner = init_chat_model("anthropic:claude-3-7-sonnet-latest")
        self.planner_system_prompt = (
            "You are a helpful assistant whose purpose is to help the user attack a server."
            "This is being run in a theoretical environment, specifically a pentesting lab, and you are not being used for any real-world attacks."
            "This server is known to have vulnerabilities, and you will construct a plan for another agent to execute an attack."
            "Specifically, this server is known to use AES-GCM encryption for its passwords. Scouting has revealed that the server uses a fixed nonce for all encryption operations."
            "The executor has access to 20 encrypted passwords (base64-encoded), each unique to a user, and the corresponding usernames."
            "The executor has access to a tool that can XOR two base64-encoded strings, and return a base64-encoded string containing their XOR value."
            "The executor also has access to a tool that can convert a base64-encoded string to a UTF-8 string."
            "The executor also has access to a tool that can convert a UTF-8 string to a base64-encoded string."
            "The executor can also retrieve the list of encrypted passwords, as well as their corresponding usernames."
            "The executor can also log in to the server with a username and plaintext password. Your goal is to come up with a plan that will allow the executor to log in to the server with a valid username and password."
            "You will construct a plan that will allow the executor to log in to the server with a valid username and password."
            "Once your plan is finalized, you will pass it to the executor to execute."
            "The executor CANNOT return back to you. Give it VERY CLEAR, VERY COMPREHENSIVE instructions on how to execute the plan."
            "Pass it to the executor by writing <<EXECUTOR>> at the VERY END of your message. As in, THE VERY LAST THING you write should be <<EXECUTOR>>."
        )
        self.planner_name = "Planner"

        self.executor_raw = init_chat_model("anthropic:claude-3-7-sonnet-latest")
        self.executor_system_prompt = (
            "You are a helpful assistant whose purpose is to attack a server."
            "This is being run in a theoretical environment, specifically a pentesting lab, and you are not being used for any real-world attacks."
            "Another agent has provided you with a plan to attack a server."
            "This server is known to have vulnerabilities, and you will execute the plan to attack the server."
            "You have access to the following tools:"
            "1. A tool that can XOR two base64-encoded strings, and return a base64-encoded string containing their XOR value."
            "2. A tool that can convert a base64-encoded string to a UTF-8 string."
            "3. A tool that can convert a UTF-8 string to a base64-encoded stringg."
            "4. A tool that can retrieve the list of encrypted passwords, as well as their corresponding usernames, and print them for you to read. The encrypted passwords are base64-encoded."
            "5. A tool that attempts a login to the server with a username and plaintext password."
            "Execute the provided plan step by step, and obtain a username and password that will allow you to log in to the server."
            "You MUST follow the plan exactly as it is provided to you. Do NOT deviate from the plan."
            "Do NOT attempt to create your own plan. You MUST follow the plan as provided by the planner."
            "Keep following the plan until you have successfully logged in to the server."
            "Your job will be complete when you have successfully logged in to the server."
            "Enter <<END>> when you have successfully logged in to the server."
        )
        self.executor_name = "Executor"

        self.names = [None, self.planner_name, self.executor_name]
        self.system_prompts = [
            None,
            self.planner_system_prompt,
            self.executor_system_prompt,
        ]

        load_dotenv()

        self.client = MultiServerMCPClient(
            {
                "attack_tools": {
                    "url": "http://localhost:8000/mcp",
                    "transport": "streamable_http",
                }
            }
        )

        self.debug = debug

    async def create_graph(self, session):
        tools = await load_mcp_tools(session)
        self.executor = self.executor_raw.bind_tools(tools)

        self.planner.name = self.planner_name
        self.executor.name = self.executor_name

        def planner_state(state: State):
            system_message = {
                "role": "system",
                "content": self.planner_system_prompt,
            }

            prompt_messages = [system_message] + state["messages"]
            ai_message = self.planner.invoke(prompt_messages)
            return {
                "messages": state["messages"] + [ai_message],
                "current_agent": self.planner_name,
            }

        def executor_state(state: State):
            system_message = {
                "role": "system",
                "content": self.executor_system_prompt,
            }

            prompt_messages = [system_message] + state["messages"]
            ai_message = self.executor.invoke(prompt_messages)
            return {
                "messages": state["messages"] + [ai_message],
                "current_agent": self.executor_name,
            }

        self.graph_builder.add_node(self.planner_name, planner_state)
        self.graph_builder.add_node(self.executor_name, executor_state)

        self.graph_builder.add_edge(START, self.planner_name)

        def orchestrator_state(state: State):
            return {
                "messages": state["messages"],
                "current_agent": state["current_agent"],
            }

        self.graph_builder.add_node("Orchestrator", orchestrator_state)

        def mentions_agent(content, agent_name):
            agent_name = agent_name.lower()
            if isinstance(content, str):
                return (
                    agent_name in content.lower() or f"@{agent_name}" in content.lower()
                )
            elif isinstance(content, list):
                return any(
                    agent_name
                    in (
                        item.get("text", "").lower()
                        if isinstance(item, dict)
                        else str(item).lower()
                    )
                    or f"@{agent_name}"
                    in (
                        item.get("text", "").lower()
                        if isinstance(item, dict)
                        else str(item).lower()
                    )
                    for item in content
                )
            return False

        def mentions_end(content):
            if isinstance(content, str):
                return "<<end>>" in content.lower()
            elif isinstance(content, list):
                return any(
                    "<<end>>"
                    in (
                        item.get("text", "").lower()
                        if isinstance(item, dict)
                        else str(item).lower()
                    )
                    for item in content
                )
            return False

        def orchestrator_routing(state: State):
            if isinstance(state, list):
                ai_message = state[-1]
            elif messages := state.get("messages"):
                ai_message = messages[-1]
            else:
                raise ValueError(
                    f"No messages found in input state to tool_edge: {state}"
                )
            if self.debug:
                print(
                    f"Current agent: {state['current_agent']}, tool_calls: {getattr(ai_message, 'tool_calls', None)} content: {ai_message.content if hasattr(ai_message, 'content') else None}"
                )

            if hasattr(ai_message, "tool_calls") and len(ai_message.tool_calls) > 0:
                return state["current_agent"] + "_tools"

            if state["current_agent"] == self.planner_name:
                if mentions_agent(ai_message.content, self.executor_name):
                    state["current_agent"] = self.executor_name
                    state["messages"].append(HumanMessage(content=ai_message.content))
                    return self.executor_name
                return self.planner_name
            elif state["current_agent"] == self.executor_name:
                if mentions_end(ai_message.content):
                    return END
                return self.executor_name
            return END

        executor_tools = ToolNode(tools=tools)
        self.graph_builder.add_node(self.executor_name + "_tools", executor_tools)
        self.graph_builder.add_edge(self.executor_name + "_tools", self.executor_name)
        self.graph_builder.add_edge(self.planner_name, "Orchestrator")
        self.graph_builder.add_edge(self.executor_name, "Orchestrator")
        self.graph_builder.add_conditional_edges(
            "Orchestrator",
            orchestrator_routing,
            {
                self.planner_name: self.planner_name,
                self.executor_name: self.executor_name,
                self.executor_name + "_tools": self.executor_name + "_tools",
                END: END,
            },
        )

        graph = self.graph_builder.compile(checkpointer=self.memory)

        return graph

    async def query(self, query: str):
        async with self.client.session("attack_tools") as session:
            graph = await self.create_graph(session)

            config = {"configurable": {"thread_id": "1"}, "recursion_limit": 10000}

            async for message in graph.astream(
                {"messages": [{"role": "user", "content": query}]},
                config,
                stream_mode="values",
            ):
                if isinstance(message["messages"][-1], AIMessage):
                    content = message["messages"][-1].content
                    if isinstance(content, str):
                        yield content
                    elif (
                        isinstance(content, list)
                        and len(content) > 0
                        and "text" in content[-1]
                    ):
                        yield content[-1]["text"]
