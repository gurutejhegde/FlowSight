#!/bin/bash
echo "Resetting NullTrace state..."
rm -f alerts.db
rm -rf logs/zeek/*
echo "Reset complete."
