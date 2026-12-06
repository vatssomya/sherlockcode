import hashlib


def etag(body):
    return hashlib.md5(body.encode()).hexdigest()


def cache_key(url):
    return "page:" + hashlib.sha1(url.encode()).hexdigest()
