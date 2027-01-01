ALTER TABLE qos_policies ADD COLUMN cpu_cores REAL;
ALTER TABLE qos_policies ADD COLUMN mbps_rd REAL;
ALTER TABLE qos_policies ADD COLUMN mbps_wr REAL;
ALTER TABLE qos_policies ADD COLUMN iops_rd REAL;
ALTER TABLE qos_policies ADD COLUMN iops_wr REAL;
