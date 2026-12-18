# Legacy reference material

gui_live_repair_reference.py is the retired S1.2 independent live-repair
driver retained only as historical reference for audit and legacy/demo
reproduction (#283-A / #354). It is not a production repair path. Production
repair must use RepairJobV1 through the unified Jobs Service.

The executable scripts/gui_live_repair.py entry now only returns
legacy_gui_live_repair_retired (exit 3). Running the reference directly is
refused unless BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR=1 is set explicitly for
legacy/demo reproduction; reference tests are clearly legacy-only.
