package com.dreadnought;

import org.springframework.stereotype.Component;
import org.springframework.beans.factory.annotation.Value;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.KubernetesClientBuilder;

import jakarta.annotation.PostConstruct;

/**
 * Kubernetes client manager for tracking and managing scanner pods.
 * Discovers pods by type labels (trivy, grype, checkov) in the configured namespace,
 * maintains their busy/free status, and provides pod assignment and release
 * functionality for scan task orchestration.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
@Component
public class K8sClient {
    /** Map of scanner type to list of pod names discovered from Kubernetes. */
    private Map<String, List<String>> podsByType;
    /** Thread-safe map tracking the busy status of each pod by name. */
    private final Map<String, Boolean> podBusyStatus;
    
    /** Kubernetes namespace to discover pods in, defaults to "default". */
    @Value("${kubernetes.namespace:default}")
    private String namespace;
    
    /**
     * Constructs a new K8sClient with an empty thread-safe busy status map.
     * Pod discovery occurs during PostConstruct initialization.
     */
    public K8sClient() {
        this.podBusyStatus = new ConcurrentHashMap<>();
    }
    
    /**
     * Initializes the client by discovering all scanner pods in the configured namespace.
     * Queries Kubernetes for pods labeled with "app=trivy", "app=grype", and "app=checkov",
     * stores their names grouped by scanner type, and initializes all pods as free.
     */
    @PostConstruct
    public void init() {
        String[] scannerTypes = {"trivy", "grype", "checkov"};
        
        try (KubernetesClient client = new KubernetesClientBuilder().build()) {
            podsByType = Arrays.stream(scannerTypes)
                .collect(Collectors.toMap(
                    type -> type,
                    type -> client.pods()
                        .inNamespace(namespace)
                        .withLabel("app=" + type)
                        .list()
                        .getItems()
                        .stream()
                        .map(pod -> pod.getMetadata().getName())
                        .collect(Collectors.toList())
                ));
        }
        
        // Initialize all pod statuses as free
        podsByType.values().stream()
            .flatMap(List::stream)
            .forEach(podName -> podBusyStatus.put(podName, false));
    }
    
    /**
     * Returns the name of a free Trivy pod, or null if all are busy.
     *
     * @return pod name or null
     */
    public String getFreeTrivyPod() {
        return getFreePodByType("trivy");
    }
    
    /**
     * Returns the name of a free Grype pod, or null if all are busy.
     *
     * @return pod name or null
     */
    public String getFreeGrypePod() {
        return getFreePodByType("grype");
    }
    
    /**
     * Returns the name of a free Checkov pod, or null if all are busy.
     *
     * @return pod name or null
     */
    public String getFreeCheckovPod() {
        return getFreePodByType("checkov");
    }
    
    /**
     * Marks a pod as busy to assign it a scan task.
     * Only succeeds if the pod exists and is currently free.
     *
     * @param podName the name of the pod to assign
     * @return true if the pod was successfully marked as busy, false if already busy or not found
     */
    public boolean assignTaskToPod(String podName) {
        if (podBusyStatus.containsKey(podName) && !podBusyStatus.get(podName)) {
            podBusyStatus.put(podName, true);
            return true;
        }
        return false;
    }
    
    /**
     * Marks a pod as free after completing its assigned task.
     *
     * @param podName the name of the pod to release
     * @return true if the pod was successfully marked as free, false if not found
     */
    public boolean releasePod(String podName) {
        if (podBusyStatus.containsKey(podName)) {
            podBusyStatus.put(podName, false);
            return true;
        }
        return false;
    }
    
    /**
     * Checks whether a pod is currently marked as busy.
     *
     * @param podName the name of the pod to check
     * @return true if the pod is busy, false if free or not found
     */
    public boolean isPodBusy(String podName) {
        return podBusyStatus.getOrDefault(podName, false);
    }
    
    /**
     * Returns a list of all busy pods of a given scanner type.
     *
     * @param type the scanner type (trivy, grype, checkov)
     * @return list of busy pod names, empty list if type not found
     */
    public List<String> getBusyPodsByType(String type) {
        return podsByType.getOrDefault(type, Collections.emptyList()).stream()
            .filter(pod -> podBusyStatus.getOrDefault(pod, false))
            .collect(Collectors.toList());
    }
    
    /**
     * Returns a list of all free pods of a given scanner type.
     *
     * @param type the scanner type (trivy, grype, checkov)
     * @return list of free pod names, empty list if type not found
     */
    public List<String> getFreePodsByType(String type) {
        return podsByType.getOrDefault(type, Collections.emptyList()).stream()
            .filter(pod -> !podBusyStatus.getOrDefault(pod, true))
            .collect(Collectors.toList());
    }
    
    /**
     * Returns the list of all Trivy pod names.
     *
     * @return list of Trivy pod names
     */
    public List<String> getTrivyPods() {
        return podsByType.get("trivy");
    }
    
    /**
     * Returns the list of all Grype pod names.
     *
     * @return list of Grype pod names
     */
    public List<String> getGrypePods() {
        return podsByType.get("grype");
    }
    
    /**
     * Returns the list of all Checkov pod names.
     *
     * @return list of Checkov pod names
     */
    public List<String> getCheckovPods() {
        return podsByType.get("checkov");
    }
    
    /**
     * Finds the first free pod of the specified scanner type.
     *
     * @param type the scanner type to search for
     * @return the name of the first free pod, or null if none available or type not found
     */
    private String getFreePodByType(String type) {
        List<String> pods = podsByType.get(type);
        if (pods == null || pods.isEmpty()) {
            return null;
        }
        
        return pods.stream()
            .filter(pod -> !podBusyStatus.getOrDefault(pod, true))
            .findFirst()
            .orElse(null);
    }
    
    /**
     * Returns statistics about pod usage grouped by scanner type.
     * For each scanner type, provides total, busy, and free pod counts.
     *
     * @return map of scanner type to statistics map containing "total", "busy", and "free" counts
     */
    public Map<String, Map<String, Integer>> getPodsStats() {
        Map<String, Map<String, Integer>> stats = new HashMap<>();
        
        for (String type : podsByType.keySet()) {
            Map<String, Integer> typeStats = new HashMap<>();
            List<String> pods = podsByType.get(type);
            
            long busyCount = pods.stream()
                .filter(pod -> podBusyStatus.getOrDefault(pod, false))
                .count();
                
            typeStats.put("total", pods.size());
            typeStats.put("busy", (int) busyCount);
            typeStats.put("free", pods.size() - (int) busyCount);
            
            stats.put(type, typeStats);
        }
        
        return stats;
    }
}