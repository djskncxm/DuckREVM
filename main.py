from src.parse import TraceParser
from src.matcher import Matcher


def main():
    Parser = TraceParser("./trace_logs/code.log")
    matcher = Matcher(Parser, "./config/handlers_config.json")
    matcher.match()


if __name__ == "__main__":
    main()
