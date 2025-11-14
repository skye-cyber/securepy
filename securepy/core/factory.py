from typing import Dict, Type
from .base import BaseValidator, CompositeValidator


class ValidatorFactory:
    def __init__(self):
        self._registry: Dict[str, Type[BaseValidator]] = {}

    def register(self, name: str, validator_class: Type[BaseValidator]):
        if name in self._registry:
            raise ValueError(f"Validator '{name}' already registered")
        self._registry[name] = validator_class

    def create(self, name: str, **kwargs) -> BaseValidator:
        if name not in self._registry:
            raise ValueError(f"Unknown validator: {name}")
        return self._registry[name](**kwargs)

    def pipeline(
        self, *validator_names: str, fail_fast: bool = True, **kwargs
    ) -> "CompositeValidator":
        validators = [self.create(name, **kwargs) for name in validator_names]
        return CompositeValidator(*validators, fail_fast=fail_fast)

    def async_pipeline(
        self, *validator_names: str, fail_fast: bool = True, **kwargs
    ) -> "CompositeValidator":
        return self.pipeline(*validator_names, fail_fast=fail_fast, **kwargs)
