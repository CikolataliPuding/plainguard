import pickle

import requests
import yaml


def load_session(cookie: bytes):
    return pickle.loads(cookie)


def load_settings(text: str):
    return yaml.load(text, Loader=yaml.Loader)


def fetch_prices():
    return requests.get("https://prices.example.com", verify=False).json()
