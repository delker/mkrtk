"""A simple Python module demonstrating basic function structure."""


def print_hi(name: str) -> None:
    """Print a greeting message.

    Args:
        name: The name to greet.
    """
    print(f'Hi, {name}')


def main() -> None:
    """Entry point for the script."""
    print_hi('World')


if __name__ == '__main__':
    main()


