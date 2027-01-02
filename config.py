import json


DEFAULT_SETTINGS = {
    "threshold": 5,
    "window": 5,
    "correlation_window": 5,
    "spray_user_threshold": 5,
    "account_failure_threshold": 5,
    "account_ip_threshold": 3,
    "success_failure_threshold": 3,
    "brute_force_enabled": True,
    "password_spraying_enabled": True,
    "account_attack_enabled": True,
    "success_after_failures_enabled": True
}


def resolve_settings(
    settings=None, *, threshold=None, window=None
):
    resolved = DEFAULT_SETTINGS.copy()

    if settings is not None:
        if not isinstance(settings, dict):
            raise ValueError(
                "Configuration must be a JSON object."
            )

        unknown_keys = set(settings) - set(DEFAULT_SETTINGS)

        if unknown_keys:
            raise ValueError(
                f"Unknown configuration settings: {unknown_keys}"
            )

        resolved.update(settings)

    if threshold is not None:
        resolved["threshold"] = threshold

    if window is not None:
        resolved["window"] = window

    for key, value in resolved.items():
        default = DEFAULT_SETTINGS[key]

        if type(default) is bool:
            if type(value) is not bool:
                raise ValueError(
                    f"{key} must be true or false."
                )

        elif type(value) is not int or value < 1:
            raise ValueError(
                f"{key} must be a positive integer."
            )

    return resolved


def reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(
                f"Duplicate configuration key: {key}"
            )

        result[key] = value

    return result


def load_config(file_path=None):
    if file_path is None:
        return resolve_settings()

    with open(file_path, "r", encoding="utf-8") as file:
        settings = json.load(
            file,
            object_pairs_hook=reject_duplicate_keys
        )

    if not isinstance(settings, dict):
        raise ValueError(
            "Configuration must be a JSON object."
        )

    return resolve_settings(settings)