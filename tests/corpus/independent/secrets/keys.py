import os

AWS_ACCESS_KEY_ID = "AKIAFAKECORPUS1234XY"  # EXPECT[SECRET]
aws_secret_access_key = "fAkEcOrPuS0123456789abcdefghijklmnopqrst"  # EXPECT[SECRET]
PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAfakecorpusfakecorpusfakecorpusfakecorpusfakecorpus
-----END RSA PRIVATE KEY-----"""  # (label on the BEGIN line is not possible inside the string)
password = os.environ["PASSWORD"]  # SAFE[SECRET]
api_key = get_secret("api_key")  # SAFE[SECRET]
token = None  # SAFE[SECRET]
PASSWORD_HELP_TEXT = "Use at least twelve characters"  # SAFE[SECRET]
example_key = "AKIAIOSFODNN7EXAMPLE"  # documented AWS sample: expected to be INFO at most, not labelled
