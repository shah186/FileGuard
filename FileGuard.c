
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/crypto.h>
#include <crypto/hash.h>
#include <linux/namei.h>
#include <linux/dcache.h>
#include <linux/workqueue.h>
#include <linux/slab.h>
#include <linux/jiffies.h>
#include <linux/string.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("FileGuard");
MODULE_DESCRIPTION("File Integrity Guardian");

/* Files to watch (can be changed when loading the module) */
static char *file1 = "/home/sensor/file1.txt";
static char *file2 = "/home/sensor/file2.txt";
static char *file3 = "/home/sensor/file3.txt";

module_param(file1, charp, 0444);
module_param(file2, charp, 0444);
module_param(file3, charp, 0444);

#define COUNT 3
#define HASH_SIZE 32

/* Information saved for each watched file */
struct fg_file {
    struct path path;
    char *original_path;
    u8 hash[HASH_SIZE];
    int active;
    int alerted;
};

static struct fg_file files[COUNT];
static struct delayed_work monitor_work;

static char *paths[COUNT];

/* Make a SHA-256 hash (fingerprint) of a file */
static int calculate_hash(struct path *path, u8 *result)
{
    struct file *fp;
    struct crypto_shash *tfm;
    struct shash_desc *desc;
    char *buffer;
    loff_t pos = 0;
    int ret = 0;
    ssize_t n;

    /* Open the file for reading */
    fp = dentry_open(path, O_RDONLY, current_cred());
    if (IS_ERR(fp))
        return PTR_ERR(fp);

    /* Get the SHA-256 algorithm */
    tfm = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(tfm)) {
        ret = PTR_ERR(tfm);
        goto close_file;
    }

    /* Get memory for hashing and reading */
    desc = kmalloc(sizeof(*desc) +
                   crypto_shash_descsize(tfm), GFP_KERNEL);

    buffer = kmalloc(PAGE_SIZE, GFP_KERNEL);

    if (!desc || !buffer) {
        ret = -ENOMEM;
        goto cleanup;
    }

    desc->tfm = tfm;
    /* Start the hash */
    ret = crypto_shash_init(desc);

    if (ret)
        goto cleanup;

    /* Read the file in parts and add each part to the hash */
    while ((n = kernel_read(fp, buffer, PAGE_SIZE, &pos)) > 0) {
        ret = crypto_shash_update(desc, buffer, n);
        if (ret)
            goto cleanup;
    }

    if (n < 0) {
        ret = n;
        goto cleanup;
    }

    /* Get the final hash */
    ret = crypto_shash_final(desc, result);

/* Free memory and close the file */
cleanup:
    kfree(buffer);
    kfree(desc);
    crypto_free_shash(tfm);

close_file:
    filp_close(fp, NULL);
    return ret;
}

/* Check all files for changes */
static void check_files(struct work_struct *work)
{
    int i;
    char *current_path;
    char path_buffer[PAGE_SIZE];
    u8 new_hash[HASH_SIZE];

    for (i = 0; i < COUNT; i++) {

        if (!files[i].active)
            continue;

        /* Was the file deleted? */
        if (d_unhashed(files[i].path.dentry)) {
            if (!files[i].alerted) {
                pr_alert("FILEGUARD: File Deleted: %s\n",
                         files[i].original_path);
                files[i].alerted = 1;
            }
            continue;
        }

        /* Was the file renamed or moved? */
        current_path = d_path(&files[i].path,
                              path_buffer, PAGE_SIZE);

        if (!IS_ERR(current_path) &&
            strcmp(current_path, files[i].original_path) != 0) {
            pr_alert("FILEGUARD: File Renamed: %s\n",
                     files[i].original_path);
            continue;
        }

        /* Was the content changed? Compare new hash with old hash */
        if (calculate_hash(&files[i].path, new_hash) == 0) {
            if (memcmp(new_hash, files[i].hash,
                       HASH_SIZE) != 0) {
                pr_alert("FILEGUARD: Modification Detected: %s\n",
                         files[i].original_path);
                files[i].alerted = 1;
            }
        }
    }

    /* Check again after 2 seconds */
    schedule_delayed_work(&monitor_work, 2 * HZ);
}

/* Runs when the module is loaded */
static int __init fig_init(void)
{
    int i, ret;

    paths[0] = file1;
    paths[1] = file2;
    paths[2] = file3;

    pr_info("FILEGUARD: Starting Module\n");

    for (i = 0; i < COUNT; i++) {

        /* Find the file */
        ret = kern_path(paths[i], LOOKUP_FOLLOW,
                        &files[i].path);

        if (ret) {
            pr_err("FILEGUARD: Cannot open %s\n", paths[i]);
            goto error;
        }

        /* Save the file name */
        files[i].original_path =
            kstrdup(paths[i], GFP_KERNEL);

        if (!files[i].original_path) {
            ret = -ENOMEM;
            path_put(&files[i].path);
            goto error;
        }

        /* Save the first hash to compare later */
        ret = calculate_hash(&files[i].path, files[i].hash);

        if (ret) {
            path_put(&files[i].path);
            kfree(files[i].original_path);
            files[i].original_path = NULL;
            goto error;
        }

        files[i].active = 1;

        pr_info("FILEGUARD: Baseline Created: %s\n", paths[i]);
    }

    /* Start checking the files after 2 seconds */
    INIT_DELAYED_WORK(&monitor_work, check_files);
    schedule_delayed_work(&monitor_work, 2 * HZ);

    return 0;

/* If something failed, clean up */
error:
    while (--i >= 0) {
        path_put(&files[i].path);
        kfree(files[i].original_path);
        files[i].active = 0;
    }

    return ret;
}

/* Runs when the module is removed: stop checking and free memory */
static void __exit fig_exit(void)
{
    int i;

    cancel_delayed_work_sync(&monitor_work);

    for (i = 0; i < COUNT; i++) {
        if (files[i].active) {
            path_put(&files[i].path);
            kfree(files[i].original_path);
        }
    }

    pr_info("FILEGUARD: Module Unloaded\n");
}

module_init(fig_init);
module_exit(fig_exit);
