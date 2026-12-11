# Kubernetes PodDisruptionBudgets for Safe Node Drains

Configuring a PodDisruptionBudget declares the minimum number of healthy replicas that must remain available during voluntary cluster maintenance such as node drains or rolling kernel upgrades, causing the Kubernetes eviction API to throttle drains until replacements start.
