#!/bin/bash
# Provisions an Azure VM to run CatPhish on. Run once, from anywhere with
# the Azure CLI logged in (`az login`). Fill in your own values:
#
#   RG=<resource-group> LOCATION=<region> SIZE=<vm-size> ADMIN_USER=<login> \
#     bash deploy/azure-provision.sh
#
# Creates: a resource group, an Ubuntu VM, an SSH key if you have none, and
# firewall rules for 80/443. Prints the hostname to use everywhere else.
#
# Safe to re-run: every step is idempotent, so a failure partway through can
# be fixed and the script run again without duplicating anything.

set -e

RG="${RG:?set RG to a resource group name}"

# Some subscriptions limit which regions you can use, and not every region
# has every size. To see what yours allows:
#   az policy assignment list --query "[].parameters" -o json
#   az vm list-skus --location <region> --resource-type virtualMachines \
#     --query "[?length(restrictions)==\`0\`].name" -o tsv
LOCATION="${LOCATION:?set LOCATION to an Azure region}"

# Any x86 size. Chromium alone peaks near 1 GB, so 2 GB of RAM or more is
# best. azure-bootstrap.sh adds swap for smaller ones. To resize later:
#   az vm deallocate -g <resource-group> -n <vm> && \
#   az vm resize -g <resource-group> -n <vm> --size <vm-size> && \
#   az vm start -g <resource-group> -n <vm>
SIZE="${SIZE:?set SIZE to a VM size}"

# The login name for SSH.
ADMIN_USER="${ADMIN_USER:?set ADMIN_USER to a login name}"

VM="${VM:-catphish}"
# Must be unique within the region. Azure hands out
# <label>.<region>.cloudapp.azure.com free, which is a real hostname that
# Let's Encrypt will issue for -- that's why this app needs no purchased
# domain.
DNS_LABEL="${DNS_LABEL:-catphish-$RANDOM}"

echo "==> Subscription"
# No spaces inside --query: the CLI parses the JMESPath as one argument and
# an unquoted space splits it into two, which fails with a confusing
# "invalid jmespath_type value".
az account show --query '{name:name,user:user.name}' -o tsv

echo "==> Resource group $RG in $LOCATION"
# A group's region is fixed when it is created. Re-creating an existing one
# in a different region fails with InvalidResourceGroupLocation, and worse,
# az vm create then inherits the OLD region. Say so plainly instead.
EXISTING="$(az group show --name "$RG" --query location -o tsv 2>/dev/null || true)"
if [ -n "$EXISTING" ] && [ "$EXISTING" != "$LOCATION" ]; then
  echo "ERROR: resource group $RG already exists in $EXISTING, not $LOCATION."
  echo "       Either delete it:  az group delete -n $RG --yes"
  echo "       or run this again with another name in RG"
  exit 1
fi
az group create --name "$RG" --location "$LOCATION" --output none

echo "==> VM $VM ($SIZE). This takes a couple of minutes."
# --generate-ssh-keys reuses ~/.ssh/id_rsa when it exists and creates one
# when it doesn't, so this neither overwrites an existing key nor demands
# you make one first.
az vm create \
  --resource-group "$RG" \
  --name "$VM" \
  --location "$LOCATION" \
  --image Ubuntu2404 \
  --size "$SIZE" \
  --admin-username "$ADMIN_USER" \
  --generate-ssh-keys \
  --public-ip-address-dns-name "$DNS_LABEL" \
  --public-ip-sku Standard \
  --os-disk-size-gb 30 \
  --output none

echo "==> Opening 80 and 443"
# Azure blocks everything except SSH by default. The instance firewall is a
# separate layer, handled in azure-bootstrap.sh -- both have to allow the
# traffic or Let's Encrypt cannot reach the server to validate the domain.
az vm open-port --resource-group "$RG" --name "$VM" --port 80 --priority 1001 --output none
az vm open-port --resource-group "$RG" --name "$VM" --port 443 --priority 1002 --output none

FQDN="$(az vm show -d --resource-group "$RG" --name "$VM" --query fqdns -o tsv)"
IP="$(az vm show -d --resource-group "$RG" --name "$VM" --query publicIps -o tsv)"

echo ""
echo "============================================================"
echo "  Hostname : $FQDN"
echo "  IP       : $IP"
echo "  SSH      : ssh $ADMIN_USER@$FQDN"
echo "============================================================"
echo ""
echo "Next:"
echo "  1. Register this OAuth redirect URI on your Google client:"
echo "       https://$FQDN/auth/google/callback"
echo "  2. Copy the bootstrap up and run it:"
echo "       scp deploy/azure-bootstrap.sh $ADMIN_USER@$FQDN:~"
echo "       ssh $ADMIN_USER@$FQDN 'bash azure-bootstrap.sh'"
echo ""
echo "Watch the cost at https://portal.azure.com > Cost Management."
