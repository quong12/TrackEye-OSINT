"""The scan modules. Each run(job, target, opts) streams its findings through the job."""
from . import crypto, deep, dorks, email, network, person, phone, photo, username

MODULES = {
    "deep": deep.run,
    "username": username.run,
    "person": person.run,
    "email": email.run,
    "domain": network.run_domain,
    "ip": network.run_ip,
    "phone": phone.run,
    "crypto": crypto.run,
    "dorks": dorks.run,
}
