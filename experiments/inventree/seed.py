"""Run inside the isolated InvenTree container after migrations."""
import json
import secrets
from pathlib import Path
from django.contrib.auth.models import User
from part.models import Part
from stock.models import StockItem, StockLocation
from users.models import ApiToken, UserProfile

directory = Path('/home/inventree/data/intent-experiment')
directory.mkdir(exist_ok=True)
file = directory/'credentials.json'
if file.exists():
    credentials = json.loads(file.read_text())
else:
    credentials = {'username': 'intent-research', 'password': secrets.token_urlsafe(24)}
user, _ = User.objects.get_or_create(username=credentials['username'], defaults={'email': 'research@example.invalid'})
UserProfile.objects.get_or_create(user=user)  # Management shell suppresses the normal creation signal.
user.is_staff = user.is_superuser = user.is_active = True
user.set_password(credentials['password'])
user.save()
if 'token' not in credentials:
    token = ApiToken.objects.create(user=user, name='local integration experiment')
    credentials['token'] = token.token
file.write_text(json.dumps(credentials))
file.chmod(0o600)
part, _ = Part.objects.get_or_create(name='Gateway experiment fastener', defaults={'description': 'Synthetic inventory for local reproducible research', 'active': True, 'component': True})
locations = [StockLocation.objects.get_or_create(name=name)[0] for name in ['Research receiving', 'Research assembly']]
state = {'part': part.pk, 'locations': [loc.pk for loc in locations]}
(directory/'fixture.json').write_text(json.dumps(state))
print(json.dumps({'seeded': True, **state}))
