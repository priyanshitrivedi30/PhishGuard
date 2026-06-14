from parser.email_parser import parse_email
import json

sample = b'''From: security@paypa1.com
To: victim@gmail.com
Subject: URGENT: Your account has been suspended
Reply-To: attacker@evil.xyz
Message-ID: 

Click here to verify: http://paypa1.com/verify
'''

result = parse_email(sample)
print(json.dumps(result, indent=2))