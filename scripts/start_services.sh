#!/bin/bash
# Lance tous les services nécessaires au portail captif

echo "Démarrage des services..."

sudo service mysql start
echo "  ✓ MySQL"

sudo service freeradius start 2>/dev/null || echo "  ⚠ FreeRADIUS (pas encore installé)"

echo ""
echo "Statut :"
sudo service mysql status | grep -E "running|stopped"

echo ""
echo "Prêt ! Lance ensuite : source venv/bin/activate && python3 app.py"
