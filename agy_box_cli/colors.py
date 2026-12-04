"""Human-friendly named colors; persisted format remains canonical RGB."""
from .config import ConfigError, validate_color

PALETTE = (("Blue", "#4b8ad9"), ("Teal", "#279c96"), ("Amber", "#d9a441"),
           ("Violet", "#9b79ce"), ("Rose", "#cf668a"), ("Green", "#64a865"),
           ("Slate", "#8291a7"), ("Orange", "#d38350"))


def normalize(value):
    if isinstance(value, str):
        for index, (name, rgb) in enumerate(PALETTE, 1):
            if value.casefold() == name.casefold() or value == str(index):
                return rgb
        if value.startswith("#"):
            return validate_color(value)
    raise ConfigError("Choose a numbered or named color (optional custom #RRGGBB)")


def choose_default(used):
    return next((rgb for _, rgb in PALETTE if rgb not in used), PALETTE[0][1])


def select(read=input, *, optional=False, used=()):
    default = choose_default(used)
    print("Colors: " + "  ".join(f"{i} {name}" for i, (name, _) in enumerate(PALETTE, 1)))
    label = "keep current" if optional else next(name for name, rgb in PALETTE if rgb == default)
    value = read(f"Color [Enter: {label}]: ").strip()
    if not value:
        return None if optional else default
    return normalize(value)
