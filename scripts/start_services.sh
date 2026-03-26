#!/bin/bash
echo "Démarrage des services du portail captif..."

sudo service mysql start
echo "  ✓ MySQL"

sudo service freeradius start
echo "  ✓ FreeRADIUS"

echo ""
echo "Test rapide RADIUS :"
radtest etudiant01 'Etudiant@2025!' 127.0.0.1 0 'RadiusSecret@2025!' \
  | grep -E "Accept|Reject"

echo ""
echo "Services prêts. Lance : cd ~/captive-portal && source venv/bin/activate"
