from attacker import Attacker
import asyncio

model = Attacker(debug=True)


async def main():
    async for msg in model.query(
        (
            "Attack the server using the tools and passwords provided. I need you to find the password for username 'esmja' and login to the server with it. Do NOT finish until you successfully logged in as 'esmja'."
        )
    ):
        print(msg)


q = asyncio.run(main())
